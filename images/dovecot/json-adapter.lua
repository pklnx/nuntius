-- Fixed narrow adapter for rxi/json.lua d1e3b0f5. The edge's passdb
-- (deploy/edge/dovecot/nuntius.lua) loads it from this fixed image path
-- (pklnx/nuntius#38); scripts/image-test.sh also runs it through the synthetic
-- Lua script images/dovecot/fixtures/provider-test.lua.
return function(provider)
  local function reject() error("invalid JSON transport", 0) end
  local escapes = {['"']=true, ['\\']=true, ['/']=true,
                   b=true, f=true, n=true, r=true, t=true}
  local protocols = {imap=true, pop3=true, smtp=true, lmtp=true}
  local function quoted(s)
    if type(s) ~= "string" or #s < 2 or #s > 8192 or
       s:byte(1) ~= 34 or s:byte(#s) ~= 34 then reject() end
    local i, length = 2, 0
    while i < #s do
      local c = s:byte(i)
      if c == 92 then
        i = i + 1
        c = s:sub(i, i)
        if c == "u" then
          local h = s:sub(i + 1, i + 4)
          if #h ~= 4 or not h:match("^[0-9a-fA-F]+$") or
             tonumber(h, 16) > 127 then reject() end
          i = i + 4
        elseif not escapes[c] then reject() end
      elseif c < 32 or c > 127 or c == 34 then reject() end
      i, length = i + 1, length + 1
    end
    if i ~= #s then reject() end
    return length
  end
  local function encoded_length(s)
    local n = 2
    for i = 1, #s do
      local c = s:byte(i)
      if c == 34 or c == 92 or c == 8 or c == 9 or c == 10 or c == 12 or c == 13 then
        n = n + 2
      elseif c < 32 then n = n + 6
      else n = n + 1 end
    end
    return n
  end
  return {
    decode = function(s)
      local n = quoted(s)
      local ok, result = pcall(provider.decode, s)
      if not ok or type(result) ~= "string" or #result ~= n then reject() end
      return result
    end,
    encode = function(v)
      if type(v) ~= "table" or getmetatable(v) ~= nil then reject() end
      local count, n = 0, 2
      for k, value in pairs(v) do
        if k ~= "version" and k ~= "user" and k ~= "protocol" and k ~= "password_b64" then reject() end
        count = count + 1
        if k == "version" then
          if value ~= 1 or math.type(value) ~= "integer" then reject() end
          n = n + encoded_length(k) + 2
        else
          if type(value) ~= "string" then reject() end
          local max = k == "password_b64" and 1368 or (k == "user" and 254 or 4)
          if #value == 0 or #value > max then reject() end
          n = n + encoded_length(k) + 1 + encoded_length(value)
        end
      end
      if v.version ~= 1 or type(v.user) ~= "string" or
         not protocols[v.protocol] then reject() end
      if v.protocol == "lmtp" then
        if count ~= 3 or v.password_b64 ~= nil then reject() end
      else
        if count ~= 4 or type(v.password_b64) ~= "string" or
           not v.password_b64:match("^[A-Za-z0-9+/]+=?=?$") or
           #v.password_b64 % 4 ~= 0 then reject() end
      end
      n = n + count - 1
      if n > 4096 then reject() end
      local ok, result = pcall(provider.encode, v)
      if not ok or type(result) ~= "string" or #result ~= n then reject() end
      return result
    end
  }
end
