-- Synthetic fixture only; no production credentials or scanner exception.
-- nopassword permits the isolated LMTP lookup; auth_password_verify still
-- checks the synthetic password. This is not production SASL/submission
-- auth and is never installed in an image or release configuration.
local function route(req)
  local port = "20000"
  if req.protocol == "lmtp" then port = "20002" end
  return dovecot.auth.PASSDB_RESULT_OK, {
    nopassword = "y", proxy = "y", host = "s1.store.nuntius.internal", hostip = "@EDGE@",
    port = port, ssl = "yes", user = "probe@example.org"
  }
end
function auth_passdb_lookup(req)
  return route(req)
end
function auth_password_verify(req, pass)
  if pass ~= "compose-test" then
    return dovecot.auth.PASSDB_RESULT_PASSWORD_MISMATCH, "synthetic password mismatch"
  end
  return route(req)
end
