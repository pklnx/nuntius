-- Private edge IPC v1. Never log request/response data or return arbitrary
-- passdb fields. The service owns verification, routing and signed freshness.
-- JSON comes from the nuntius-dovecot image (images/dovecot): rxi/json.lua behind
-- Nuntius's narrow adapter, which encodes only the request schema below and
-- decodes only ASCII JSON strings. Loaded as text from fixed root-owned image
-- paths, never through package.path (pklnx/nuntius#38).
local function image_lua(path) return assert(loadfile(path, "t")) end
local json = image_lua("/usr/share/dovecot/nuntius/json-adapter.lua")()(image_lua("/usr/share/dovecot/nuntius/rxi-json.lua")())
local client

-- Every temporary failure names its class and nothing else (no user,
-- password, payload or exception text): request (local input guard),
-- http<status> (transport, including Dovecot's 9xxx client errors), schema
-- (response outside the contract), verdict (the service answered tempfail)
-- or exception (any other Lua error).
local function unavailable(class)
  return dovecot.auth.PASSDB_RESULT_INTERNAL_FAILURE, "nuntius: temporarily unavailable (" .. class .. ")"
end

-- Decoder and contract violations raise this marker, so the caller can tell
-- them from other Lua errors without reading error text.
local schema_error = {}
local function invalid() error(schema_error, 0) end

-- The response schema contains objects, strings and small unsigned integers
-- only. Scan members before building a table so duplicate (also escaped) keys
-- cannot disappear in a general JSON decoder. String decoding stays with the
-- image's JSON library; depth and total input are bounded before recursion.
local function decode_response(raw)
  if type(raw) ~= "string" or #raw > 8192 then invalid() end
  local pos = 1
  local function space()
    local _, last = raw:find("^[ \t\r\n]*", pos)
    pos = (last or pos - 1) + 1
  end
  local function quoted()
    if raw:sub(pos, pos) ~= '"' then invalid() end
    local first = pos
    pos = pos + 1
    while pos <= #raw do
      local ch = raw:sub(pos, pos)
      if ch == '"' then
        pos = pos + 1
        local decoded, value = pcall(json.decode, raw:sub(first, pos - 1))
        if not decoded or type(value) ~= "string" then invalid() end
        return value
      end
      if ch == "\\" then pos = pos + 1 end
      pos = pos + 1
    end
    invalid()
  end
  local object
  object = function(depth)
    if depth > 2 or raw:sub(pos, pos) ~= "{" then invalid() end
    pos = pos + 1
    space()
    local result = {}
    if raw:sub(pos, pos) == "}" then pos = pos + 1; return result end
    while true do
      local key = quoted()
      if result[key] ~= nil then invalid() end
      space()
      if raw:sub(pos, pos) ~= ":" then invalid() end
      pos = pos + 1
      space()
      local ch = raw:sub(pos, pos)
      if ch == '"' then result[key] = quoted()
      elseif ch == "{" then result[key] = object(depth + 1)
      else
        local token = raw:match("^%d+", pos)
        if not token or #token > 5 or (#token > 1 and token:sub(1, 1) == "0") then invalid() end
        result[key] = tonumber(token)
        pos = pos + #token
      end
      space()
      ch = raw:sub(pos, pos)
      pos = pos + 1
      if ch == "}" then return result end
      if ch ~= "," then invalid() end
      space()
    end
  end
  space()
  local result = object(1)
  space()
  if pos ~= #raw + 1 then invalid() end
  return result
end

local function fields(value, required, optional)
  if type(value) ~= "table" then return false end
  for key in pairs(value) do
    if not required[key] and not (optional and optional[key]) then return false end
  end
  for key in pairs(required) do if value[key] == nil then return false end end
  return true
end

local function generation(s)
  return type(s) == "string" and (s == "0" or s:match("^[1-9][0-9]*$"))
    and (#s < 20 or (#s == 20 and s <= "18446744073709551615"))
end

local function hostname(s)
  if type(s) ~= "string" or #s == 0 or #s > 253 or s:find("[^a-z0-9.-]")
      or s:sub(1, 1) == "." or s:sub(-1) == "." or s:find("..", 1, true) then return false end
  for label in s:gmatch("[^.]+") do
    if #label > 63 or label:sub(1, 1) == "-" or label:sub(-1) == "-" then return false end
  end
  return s:find("[a-z-]") ~= nil
end

local function mailbox(s)
  if type(s) ~= "string" or #s > 254 then return false end
  local part, domain = s:match("^([^@]+)@([^@]+)$")
  return part and #part <= 64 and part:match("^[a-z0-9][a-z0-9._-]*$")
    and part:sub(-1):match("[a-z0-9]") and not part:find("..", 1, true)
    and hostname(domain) and domain:find(".", 1, true)
end

local function private_ipv4(s)
  if type(s) ~= "string" then return false end
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return false end
  for _, octet in ipairs({a, b, c, d}) do
    if #octet > 3 or tonumber(octet) > 255 or tostring(tonumber(octet)) ~= octet then return false end
  end
  a, b = tonumber(a), tonumber(b)
  return a == 10 or (a == 172 and b >= 16 and b <= 31) or (a == 192 and b == 168)
end

local function translate(result, req, lookup)
  if not fields(result, {version=true, verdict=true, user=true, generation=true}, {proxy=true})
      or result.version ~= 1 or not generation(result.generation) then return unavailable("schema") end
  if result.verdict ~= "ok" then
    if result.user ~= "" or result.proxy ~= nil then return unavailable("schema") end
    if result.verdict == "auth_failed" and not lookup then
      return dovecot.auth.PASSDB_RESULT_PASSWORD_MISMATCH, "authentication failed"
    end
    -- A lookup of an unknown recipient stays temporary (LMTP 4xx, never 5xx).
    if result.verdict == "tempfail" or result.verdict == "auth_failed" then return unavailable("verdict") end
    return unavailable("schema")
  end
  if result.generation == "0" or not mailbox(result.user) or result.user ~= req.user:lower() then return unavailable("schema") end
  if req.protocol == "smtp" then
    if result.proxy ~= nil then return unavailable("schema") end
    return dovecot.auth.PASSDB_RESULT_OK, {user=result.user}
  end
  local route = result.proxy
  local offset = ({imap=0, pop3=1, lmtp=2})[req.protocol]
  if not offset or not fields(route, {host=true, hostip=true, port=true, master=true, pass=true})
      or not hostname(route.host) or not private_ipv4(route.hostip)
      or type(route.port) ~= "number" or route.port % 4 ~= offset
      or route.port < 20000 + offset or route.port > 29996 + offset
      or route.master ~= "nuntius-master" or type(route.pass) ~= "string" or #route.pass ~= 43
      or not route.pass:match("^[A-Za-z0-9_-]+$") or not route.pass:sub(-1):match("^[AEIMQUYcgkosw048]$") then return unavailable("schema") end
  local reply = {user=result.user, proxy="y", ssl="yes", host=route.host,
    hostip=route.hostip, port=tostring(route.port), master=route.master, pass=route.pass}
  -- Dovecot requires a nonempty lookup credential. This is exclusively LMTP;
  -- no password-free SASL fallback or nopassword field exists.
  if lookup then reply.password = "{PLAIN}" .. route.pass end
  return dovecot.auth.PASSDB_RESULT_OK, reply
end

local function exchange(req, pass, lookup)
  local body = {version=1, user=req.user, protocol=req.protocol}
  if not lookup then body.password_b64 = dovecot.base64.encode(pass) end
  -- The adapter refuses any request outside the schema (an empty user, for
  -- one): a local input guard like the size bound.
  local encoded, payload = pcall(json.encode, body)
  if not encoded or type(payload) ~= "string" or #payload > 4096 then return unavailable("request") end
  local request = client:request({url="http://nuntius-edge.invalid/v1/" .. (lookup and "lookup" or "auth"), method="POST"})
  request:add_header("Content-Type", "application/json")
  -- The address of the client's connection, for nuntius-edge's limit per source.
  -- real_remote_ip is the TCP peer: no command of a client changes it.
  if not lookup and type(req.real_remote_ip) == "string" then
    request:add_header("Nuntius-Client", req.real_remote_ip)
  end
  request:set_payload(payload, true)
  local response = request:submit()
  local status = response:status()
  if status ~= 200 then
    return unavailable(type(status) == "number" and string.format("http%d", status) or "exception")
  end
  return translate(decode_response(response:payload()), req, lookup)
end

local function invoke(req, pass, lookup)
  if type(req.user) ~= "string" or #req.user > 254 then return unavailable("request") end
  if lookup then
    if req.protocol ~= "lmtp" then return unavailable("request") end
  elseif req.protocol ~= "imap" and req.protocol ~= "pop3" and req.protocol ~= "smtp" then return unavailable("request")
  elseif type(pass) ~= "string" or #pass == 0 or #pass > 1024 or pass:find("\0", 1, true) then
    return dovecot.auth.PASSDB_RESULT_PASSWORD_MISMATCH, "authentication failed"
  end
  local ok, code, reply = pcall(exchange, req, pass, lookup)
  if not ok then return unavailable(code == schema_error and "schema" or "exception") end
  return code, reply
end

function script_init()
  -- Dovecot's settings bridge expects textual booleans, not Lua booleans.
  -- The client closes an idle connection after 1s, well before the service's
  -- 10s idle timeout: the service never closes a connection the client may
  -- be writing a request to (#4 step 0). Requests are never retried.
  client = dovecot.http.client({proxy_socket_path="/run/nuntius-edge-auth/auth.sock",
    request_max_attempts=1, request_max_redirects=0, auto_redirect="no",
    max_parallel_connections=1, max_pipelined_requests=1, max_idle_time="1s",
    connect_timeout="2s", request_timeout="15s", request_absolute_timeout="15s"})
  return 0
end

function auth_password_verify(req, pass) return invoke(req, pass, false) end
function auth_passdb_lookup(req) return invoke(req, nil, true) end
