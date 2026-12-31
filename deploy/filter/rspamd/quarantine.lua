-- Nuntius, filter role: a copy of each refused mail for the quarantine on control
-- (pklnx/nuntius#167). scan.lua calls this after it has set the refusal, so nothing here can
-- change the answer to the sender. The copy leaves in the background: through the filter gate
-- to control (internal/quarantine/intake.go), which keeps it encrypted.
--
--   * No copy of mail with a login: the user sees the error. None of the gate's proof, which
--     has no address of a client.
--   * Above max_copy only the data about the mail go.
--   * If control cannot be reached, it tries again after each of copy_pauses, until copy_time
--     has passed. Then the log says that there is no copy.
--   * All copies together have a limit in number and in size: rspamd's memory is for mail. Above
--     it there is no copy, and the log says so.
--   * If rspamd stops, the copies that are waiting are lost.
--
-- When a request runs, its mail has long gone, and with it all that rspamd gave us of it. So a
-- copy holds its own bytes, never a text of the task: rspamd would send what lies in that
-- memory by then, or end.
--
-- Nothing in the log names a person: only the ID that the log has for the mail, and the reason.
local http = require 'rspamd_http'
local log = require 'rspamd_logger'
local text = require 'rspamd_text'
local util = require 'rspamd_util'

local cfg = rspamd_config:get_all_opt('nuntius')
local URL = 'http://' .. cfg.quarantine .. '/quarantine/v1/mails'
-- How many requests run at once. Control's gate allows one address four connections that have
-- not shown a certificate yet.
local UPLOADS = 2
-- Bytes of each text, and how many recipients: with every byte escaped the line stays below
-- control's limit of 64 KiB (maxLine).
local ADDRESS, SUBJECT, FINDING, RECIPIENTS = 320, 2000, 200, 20
-- What control says when it has the data about the mail.
local TAKEN = { kept = true, too_large = true, full = true }

local base -- the loop of the worker
local waiting = {} -- the copies that no request has now
local count, bytes, flying = 0, 0, 0 -- of all copies, and the requests
local go_on -- starts what is due (below)

-- A text as JSON. Bytes that are no UTF-8 stay: control replaces them.
local function quoted(s, most)
  return '"' .. s:sub(1, most):gsub('[%z\1-\31"\\\127]', function(c) return ('\\u%04x'):format(c:byte()) end) .. '"'
end

-- The line in front of the mail (Upload in internal/quarantine/intake.go).
local function describe(task, reason, finding, size, ip)
  local from = (task:get_from({ 'smtp', 'orig' }) or {})[1]
  local all, to = task:get_recipients({ 'smtp', 'orig' }) or {}, {}
  for i = 1, math.min(#all, RECIPIENTS) do to[i] = quoted(all[i].addr or '', ADDRESS) end
  return string.format('{"reason":%s,"size":%d,"from":%s,"to":[%s],"recipients":%d,"subject":%s,"client":%s,"finding":%s}\n',
    quoted(reason, FINDING), size, quoted(from and from.addr or '', ADDRESS), table.concat(to, ','), #all,
    quoted(task:get_header('Subject') or '', SUBJECT), quoted(tostring(ip), ADDRESS), quoted(finding, FINDING))
end

-- The mail as it came, in one or two parts. Postfix hands over a header line of several lines
-- with LF in it, and rspamd keeps that. A very large header stays so: the strings here take
-- memory.
local function original(task, mail)
  local head = task:get_raw_headers()
  if not head or #head > 1048576 then return mail end
  head = tostring(head)
  if tostring(mail:sub(1, #head)) ~= head then return mail end
  return (head:gsub('\r?\n', '\r\n')), #head < #mail and mail:sub(#head + 1) or nil
end

local function none(id, reason, cause)
  log.warnx(rspamd_config, 'nuntius: no copy of the refused mail: %s (mail %s, %s)', cause, id, reason)
end

-- A copy ends once, here. taken: control's word, or nil and the cause.
local function finish(c, taken, cause)
  if c.ended then return end
  c.ended = true
  count, bytes = count - 1, bytes - c.size
  c.text = nil
  if taken then
    log.infox(rspamd_config, 'nuntius: copy of the refused mail: %s (mail %s, %s)', taken, c.id, c.reason)
  else
    none(c.id, c.reason, cause)
  end
  -- Lua sees only a small object and would let the bytes lie for a long time.
  if c.size > 1048576 then collectgarbage() end
end

local function judge(c, err, code, answer)
  local word = answer and tostring(answer):match('^([%l_]+)\n?$')
  if not err and code == 200 and TAKEN[word] then return finish(c, word) end
  c.cause = err == 'IO timeout' and 'no answer' or err and 'cannot reach control: ' .. tostring(err)
    or 'control answered ' .. tostring(word or code)
  local pause = (err or code == 503) and cfg.copy_pauses[c.try]
  if not pause or util.get_ticks() + pause >= c.last then return finish(c, nil, c.cause) end
  c.at = util.get_ticks() + pause
  table.insert(waiting, c)
end

local function start(c)
  local open = true
  c.try, flying = c.try + 1, flying + 1
  -- Runs once for each request, whatever happens.
  local function ended(err, code, answer)
    if not open then return end
    open, flying = false, flying - 1
    -- With an error in here the copy would keep its place for ever.
    local ok, why = pcall(judge, c, err, code, answer)
    if not ok then finish(c, nil, 'error in quarantine.lua: ' .. tostring(why)) end
  end
  local ok, sent = pcall(http.request, {
    ev_base = base, config = rspamd_config, url = URL, method = 'POST', body = c.text, max_size = 1024,
    timeout = math.min(cfg.copy_timeout, c.last - util.get_ticks()),
    callback = function(err, code, answer)
      ended(err, code, answer)
      go_on()
    end,
  })
  -- Without a route there is no request, and nobody calls back.
  if not ok or not sent then ended(ok and 'no route' or sent) end
end

-- Starts what is due, the oldest first, and ends what has waited too long.
local function pump()
  local now = util.get_ticks()
  for i = #waiting, 1, -1 do
    if now >= waiting[i].last then
      local c = table.remove(waiting, i)
      finish(c, nil, c.cause or 'no answer')
    end
  end
  local i = 1
  while flying < UPLOADS and waiting[i] do
    if waiting[i].at <= now then start(table.remove(waiting, i)) else i = i + 1 end
  end
end

-- After each request, and once a second for the copies that wait for another try. If rspamd
-- calls back while a request starts, this runs inside itself, at most once for each copy that
-- waits: one that has failed is not due.
function go_on()
  local ok, err = pcall(pump)
  if not ok then log.errx(rspamd_config, 'nuntius: error in quarantine.lua: %s', err) end
  return true
end

rspamd_config:add_on_load(function(_, ev_base)
  base = ev_base
  rspamd_config:add_periodic(base, 1.0, go_on)
end)

-- What scan.lua calls. reason is a word that control knows, finding says more.
return function(task, reason, finding)
  local ip = task:get_from_ip()
  if task:get_user() or not ip or not ip:is_valid() then return end
  local mail = task:get_content()
  local head, rest = original(task, mail)
  local length = #head + (rest and #rest or 0)
  local whole = length <= cfg.max_copy
  local id = task:get_uid():sub(1, 6) -- as in every line of the log about this mail
  local line = describe(task, reason, finding, length, ip)
  local size = whole and length or 0 -- the line is small
  if count >= cfg.max_copies or bytes + size > cfg.max_copies_size then
    return none(id, reason, 'too many copies at once')
  end
  -- fromtable copies the bytes.
  local c = { id = id, reason = reason, size = size, text = text.fromtable(whole and { line, head, rest } or { line }),
    try = 0, at = 0, last = util.get_ticks() + cfg.copy_time }
  count, bytes = count + 1, bytes + size
  table.insert(waiting, c)
  pump()
end
