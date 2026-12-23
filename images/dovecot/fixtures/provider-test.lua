-- Isolated component proof, not the production #129 auth template or HTTP path.
local provider = assert(loadfile("/usr/share/dovecot/nuntius/rxi-json.lua"))()
local adapter = assert(loadfile("/usr/share/dovecot/nuntius/json-adapter.lua"))()(provider)
package.preload["json"] = function() return adapter end
package.loaded["json"] = nil
local json = require "json"
local function refused(f, value)
  local ok = pcall(f, value)
  assert(not ok, "expected sanitized transport refusal")
end
function script_init()
  assert(_VERSION == "Lua 5.4")
  assert(json.decode('"esc\\u0061ped"') == "escaped")
  assert(json.decode('"\\\"\\\\\\/\\b\\f\\n\\r\\t"') == '"\\/\b\f\n\r\t')
  assert(json.decode('"' .. string.rep("a", 8190) .. '"') == string.rep("a", 8190))
  for _, bad in ipairs({'{}', '[]', 'null', 'true', '1', '"x" trailing',
      '"\\u0080"', '"\\ud800"', '"\\u000"', '"\\u00gg"', '"\\x"',
      '"a"b"', '"' .. string.char(1) .. '"', '"' .. string.char(128) .. '"',
      '"' .. string.rep("a", 8191) .. '"'}) do refused(json.decode, bad) end
  for _, protocol in ipairs({"imap", "pop3", "smtp"}) do
    for _, n in ipairs({1, 72, 1024}) do
      local bytes = {}
      for i=1,n do bytes[i] = string.char((i - 1) % 255 + 1) end
      local raw = table.concat(bytes)
      local b64 = dovecot.base64.encode(raw)
      local request = json.encode({version=1, user="fixture@example.invalid",
                                  protocol=protocol, password_b64=b64})
      -- General provider decode is test-only, never the response adapter.
      local value = provider.decode(request)
      assert(dovecot.base64.decode(value.password_b64) == raw)
    end
  end
  local lookup = provider.decode(json.encode({version=1, user="fixture@example.invalid", protocol="lmtp"}))
  assert(lookup.password_b64 == nil)
  local rawuser = "a\n\t" .. string.char(255)
  assert(provider.decode(json.encode({version=1, user=rawuser, protocol="lmtp"})).user == rawuser)
  for _, bad in ipairs({{}, {version=1, user="x", protocol="bogus"},
      {version=1, user="x", protocol="lmtp", password_b64="YQ=="},
      {version=1, user="x", protocol="imap"},
      {version=1, user="x", protocol="imap", password_b64="!bad"},
      {version=1, user=string.rep("x",255), protocol="lmtp"},
      {version=1, user="x", protocol="imap", password_b64=string.rep("a",1372)},
      {version=1.0, user="x", protocol="lmtp"},
      {version=1, user="x", protocol="lmtp", extra="no"},
      setmetatable({version=1, user="x", protocol="lmtp"}, {})}) do refused(json.encode, bad) end
  dovecot.i_info("nuntius foundation JSON component checks passed")
end
function auth_password_verify(request, password)
  -- The fixture never grants authentication or mail access, even on success
  -- of its component assertions. No successful auth or production HTTP path.
  return dovecot.auth.PASSDB_RESULT_USER_UNKNOWN, "unknown fixture user"
end
