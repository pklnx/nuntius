-- Nuntius, filter role: the rule that decides about a mail (pklnx/nuntius#160).
--
-- A mail passes only if every check that it needs has finished. Everything else is
-- "try again later" (451), also an error in this file: silence is never "clean".
--   NUNTIUS_LOGIN    first: the login name without the edge's prefix, and no question to the
--                    DNS about mail with a login and about the gate's proof
--   NUNTIUS_SCAN     asks clamd about the mail and olefy about its Office files
--   NUNTIUS_SENDER, NUNTIUS_CONFIRMED  in sender.lua: signs, and looks at who sends it
--   NUNTIUS_SPAM, NUNTIUS_POINTS  in spam.lua: points for mail without a login, and mail in our
--                    name. What it must remember is in learn.lua
--   NUNTIUS_VERDICT  last: 554 for a virus, a wrong From line or spam, 451 without an answer and
--                    for a doubtful mail at its first try, or delivery, with the changes that
--                    all three files want. After a 554 quarantine.lua sends a copy to control
--
-- A check that ended without having seen everything (an encrypted file, a limit, a
-- damaged file) lets the mail pass with the header X-Nuntius-Scan. Its text is one of
-- the reasons in this file, never a name from the mail.
--
-- A module that is added to rspamd.conf must not use a priority of 1000 or more, the
-- flag "skip", or switch these symbols off: that would get past this rule.
-- scripts/filter-test.sh shows both.
local tcp = require 'rspamd_tcp'
local util = require 'rspamd_util'
local log = require 'rspamd_logger'
local ucl = require 'ucl'

local cfg = rspamd_config:get_all_opt('nuntius')
local STATE = 'nuntius_scan'
local HEADER = 'X-Nuntius-Scan'

local function endpoint(text)
  local host, port = text:match('^(.+):(%d+)$')
  return { host = host, port = tonumber(port) }
end
local clamd, olefy = endpoint(cfg.clamd), endpoint(cfg.olefy)

local function later(task, why)
  log.errx(task, 'nuntius: not checked: %s', why)
  task:set_pre_result('soft reject', 'this mail could not be checked, try again later', 'nuntius', 0, 1000)
end

-- A doubtful mail at its first try.
local function put_off(task)
  log.infox(task, 'nuntius: put off')
  task:set_pre_result('soft reject', 'please try again in 5 minutes', 'nuntius', 0, 1000)
end

-- The copy for the quarantine. The refusal stands already, and nothing here changes it: not a
-- file that is missing or broken, and no error in it.
local loaded, copy = pcall(function() return assert(dofile('/etc/nuntius/quarantine.lua')) end)
if not loaded then log.errx(rspamd_config, 'nuntius: refused mail leaves no copy: error in quarantine.lua: %s', copy) end
local function keep(task, reason, finding)
  local ok, err = loaded, copy
  if ok then ok, err = pcall(copy, task, reason, finding) end
  if not ok then log.errx(task, 'nuntius: no copy of the refused mail: error in quarantine.lua: %s', err) end
end

-- said: for the log. With a reason the quarantine gets a copy.
local function refuse(task, text, reason, finding, said)
  log.infox(task, 'nuntius: refused: %s', said or text)
  task:set_pre_result('reject', text, 'nuntius', 0, 1001)
  if reason then keep(task, reason, finding) end
end

-- Every function that rspamd calls runs in here: an error delays the mail.
local function guard(task, what, fn)
  return function(...)
    local ok, err = pcall(fn, ...)
    if not ok then
      local s = task:cache_get(STATE)
      if s then s.broken = what end
      later(task, what .. ': ' .. tostring(err))
    end
  end
end

-- The mail is delivered, but not all of it was looked at.
local function mark(s, reason) s.mark = s.mark or reason end

-- One mail must not keep a scanner busy for long: after this no further file of it
-- is asked about, and no question a second time.
local function in_time(s) return util.get_time() - s.start < cfg.last_question end

-- What clamd says about a file that it cannot read, word for word (cl_strerror of
-- ClamAV 1.4). A text that is not here means 451, never "clean".
local clamd_errors = {
  ['Bad format or broken data'] = 'damaged file',
  ["Can't parse data"] = 'damaged file',
  ["Can't unpack some data"] = 'damaged file',
  ['Exceeded max recursion depth'] = 'above a limit',
  ['Exceeded max scan size'] = 'above a limit',
  ['Exceeded max scan files'] = 'above a limit',
  ['Exceeded time limit'] = 'time limit',
}

-- Asks clamd about one text. Calls done with 'clean', 'virus', 'more' (clamd has
-- named something, so it may have left something out) or 'time'. Without an answer it
-- does not call done, and the mail waits.
-- A second question follows only after an error, not after silence.
local function ask_clamd(task, s, body, done, first, again)
  first = first or ''
  local function failed(why, silent)
    if silent or again or not in_time(s) then
      s.why = 'clamd: ' .. why
    else
      ask_clamd(task, s, body, done, first, true)
    end
  end
  local sent = tcp.request({
    task = task, host = clamd.host, port = clamd.port, timeout = cfg.clamd_timeout, stop_pattern = '\0',
    data = { util.pack('c9 c1 >I4', 'zINSTREAM', '\0', #first + #body), first, body, util.pack('>I4', 0) },
    callback = guard(task, 'answer of clamd', function(err, data)
      if err then return failed(tostring(err), tostring(err) == 'IO timeout') end
      data = tostring(data):gsub('%z', '')
      if data == 'stream: OK' then return done('clean') end
      log.infox(task, 'nuntius: clamd: %s', data)
      local name = data:match('^stream: (.+) FOUND$')
      if name and not name:match('^Heuristics%.') then
        s.virus = name
        return done('virus')
      elseif name then
        -- A guess is never a virus. Its name is in the log. spam.lua has points for
        -- phishing and for macros that start by themselves; other guesses go into Junk.
        if name:match('^Heuristics%.Encrypted%.') then
          mark(s, 'encrypted file')
        elseif name == 'Heuristics.Limits.Exceeded.MaxScanTime' then
          mark(s, 'time limit')
          return done('time')
        elseif name:match('^Heuristics%.Limits%.Exceeded%.') then
          mark(s, 'above a limit')
        elseif name:match('^Heuristics%.Phishing%.') then
          s.phishing = true
        elseif not name:match('^Heuristics%.OLE2%.ContainsMacros') then
          s.possible_virus = true
        end
        return done('more')
      end
      local reason = clamd_errors[data:match('^stream: (.+) ERROR$') or '']
      if reason == 'time limit' then
        mark(s, reason)
        return done('time')
      elseif reason and (again or not in_time(s)) then
        mark(s, reason)
        return done('more')
      end
      failed(data)
    end),
  })
  if not sent then failed('no connection') end
end

-- The parts singly, one after another, up to a limit.
local function ask_parts(task, s, limit)
  local texts = {}
  for _, part in ipairs(task:get_parts() or {}) do
    local text = part:get_content()
    if text and #text > 0 then texts[#texts + 1] = text end
    -- A multipart without parts is damaged.
    if part:is_multipart() and #(part:get_children() or {}) == 0 then mark(s, 'damaged file') end
  end
  local function ask(i)
    if i > #texts then
      s.clamd = true
    elseif i > limit then
      mark(s, 'too many parts')
      s.clamd = true
    elseif not in_time(s) then
      mark(s, 'time limit')
      s.clamd = true
    else
      ask_clamd(task, s, texts[i], function(answer)
        if answer == 'virus' or answer == 'time' then s.clamd = true else ask(i + 1) end
      end)
    end
  end
  ask(1)
end

local function check_viruses(task, s)
  -- The line in front makes clamd read the text as a mail, whatever its own first line
  -- is. Only clamd gets it.
  ask_clamd(task, s, task:get_content(), function(answer)
    -- clamd does not see everything in a specially built mail, so the parts are asked
    -- about after a clean answer too. Then many are allowed: an ordinary mail with many
    -- pictures must not get the mark, and last_question bounds the time. After another
    -- answer the limit is low. After a time limit the parts would cost the same time again.
    if answer == 'clean' then
      ask_parts(task, s, cfg.max_clean_parts)
    elseif answer == 'more' then
      ask_parts(task, s, cfg.max_parts)
    else
      s.clamd = true
    end
  end, 'Received: from nuntius\r\n')
end

-- What olefy and nuntius-olevba say about a file that olevba cannot read.
local olefy_errors = {
  ['Decrypt failed'] = 'encrypted file',
  ['Unhandled error - too short olevba response'] = 'Office file with an error',
  ['Unhandled oletools error'] = 'Office file with an error',
  ['olevba: ended early'] = 'Office file with an error',
  ['olevba: answer too long'] = 'above a limit',
  ['olevba: time limit'] = 'time limit',
}

-- Whether olevba names a macro that starts by itself, and something that loads, writes or
-- runs a file. Each alone is common in ordinary files.
local function is_active(analysis)
  local starts, acts
  for _, found in ipairs(type(analysis) == 'table' and analysis or {}) do
    local what = tostring(found.description)
    if found.type == 'AutoExec' then
      starts = true
    elseif found.type == 'Suspicious' then
      acts = acts or what:find('^May run') or what:find('^May write') or what:find('^May download') or what:find('^May create a text file')
    end
  end
  return starts and acts
end

-- Reads olefy's answer: 'read', or nil and the reason for the mark, or nothing. An error
-- counts more than a success beside it: olevba writes both for a file with a password
-- and for macros that it cannot unpack.
local function read_olefy(s, text)
  local parser = ucl.parser()
  local list = parser:parse_string(text) and parser:get_object()
  if type(list) ~= 'table' or #list == 0 then return end
  local read, reason
  for _, entry in ipairs(list) do
    if type(entry) ~= 'table' then return end
    if is_active(entry.analysis) then s.macro = true end
    if entry.json_conversion_successful == true then
      read = true
    elseif entry.type == 'error' and tostring(entry.message):find('which cannot contain VBA Macros', 1, true) then
      read = true -- RTF
    elseif entry.type == 'error' or entry.level == 'ERROR' then
      local text = tostring(entry.msg or entry.message or '')
      reason = reason or text:find('Decrypt failed', 1, true) and 'encrypted file' or 'Office file with an error'
    elseif entry.error then
      return nil, olefy_errors[entry.error]
    end
  end
  if reason then return nil, reason end
  if read then return 'read' end
end

-- Asks olefy about one file; done and the second question as for clamd.
local function ask_olefy(task, s, body, done, again)
  local function failed(why, silent)
    if silent or again or not in_time(s) then
      s.why = 'olefy: ' .. why
    else
      ask_olefy(task, s, body, done, true)
    end
  end
  local sent = tcp.request({
    task = task, host = olefy.host, port = olefy.port, timeout = cfg.olefy_timeout,
    shutdown = true, stop_pattern = '\t\n\n\t',
    data = { 'OLEFY/1.0\nMethod: oletools\nRspamd-ID: ' .. task:get_uid() .. '\n\n', body },
    callback = guard(task, 'answer of olefy', function(err, data)
      if err then return failed(tostring(err), tostring(err) == 'IO timeout') end
      local read, reason = read_olefy(s, tostring(data))
      if read then return done() end
      if not reason then return failed('an answer that is not known') end
      if reason ~= 'time limit' and not again and in_time(s) then return failed(reason) end
      log.infox(task, 'nuntius: olefy: %s', reason)
      mark(s, reason)
      done(reason)
    end),
  })
  if not sent then failed('no connection') end
end

local sender = dofile('/etc/nuntius/sender.lua')(guard)
local spam = dofile('/etc/nuntius/spam.lua')(guard, sender)

local office = {}
for name in ([[doc dot docx docm dotm dotx xls xlt xla xlsx xlsm xltx xltm xlsb xlam
  ppt pps pot ppa pptx pptm potx potm ppsx ppsm ppam ole slk mht pub]]):gmatch('%S+') do
  office[name] = true
end

-- Office files as one XML text, by the names of their formats.
local office_xml = { 'office/word/2003/wordml', 'office/2006/xmlPackage' }

local function is_office(part)
  local ending = spam.endings(part:get_filename() or '')
  if office[part:get_detected_ext() or ''] or office[ending] then return true end
  local text = part:get_content()
  local head = text and #text > 0 and tostring(text:span(1, math.min(#text, 65536))) or ''
  if not head:sub(1, 1024):find('<%?xml') then return false end
  return head:find(office_xml[1], 1, true) ~= nil or head:find(office_xml[2], 1, true) ~= nil
end

-- The Office files, one after another: olefy looks at one file at a time, so other
-- mails get their turn in between.
local function check_office(task, s)
  local files = {}
  for _, part in ipairs(task:get_parts() or {}) do
    local text = is_office(part) and part:get_content()
    if text and #text > cfg.max_office_file then
      mark(s, 'above a limit')
    elseif text and #text > 0 then
      files[#files + 1] = text
    end
  end
  local function ask(i)
    if i > #files then
      s.olefy = true
    elseif i > cfg.max_parts then
      mark(s, 'too many parts')
      s.olefy = true
    elseif not in_time(s) then
      mark(s, 'time limit')
      s.olefy = true
    else
      ask_olefy(task, s, files[i], function(reason)
        if reason == 'time limit' then s.olefy = true else ask(i + 1) end
      end)
    end
  end
  ask(1)
end

-- clamd reads a file in a ZIP only up to its limit and says OK all the same. So look at
-- the sizes in the list of each attached archive.
local function check_archives(task, s)
  for _, part in ipairs(task:get_parts() or {}) do
    local archive = part:is_archive() and part:get_archive()
    local sum = 0
    for _, file in ipairs(archive and archive:get_files_full() or {}) do
      local size = tonumber(file.uncompressed_size) or 0
      sum = sum + size
      if size > cfg.max_file or sum > cfg.max_archive then mark(s, 'above a limit') end
    end
  end
end

-- rspamd's own checks that ask the DNS who sends a mail. The files are loaded here and not by
-- rspamd.conf: if this file were empty, they would ask about the gate's proof.
for _, name in ipairs({ 'spf', 'dmarc' }) do dofile('/usr/share/rspamd/plugins/' .. name .. '.lua') end
local ask_dns = { 'SPF_CHECK', 'DKIM_CHECK', 'DMARC_CHECK' }

-- From the edge the login name comes as <8 hex digits>/<address>. Only the gate's proof has no
-- address of a client: it comes from a name of our own, which nobody outside should hear.
rspamd_config:register_symbol({
  name = 'NUNTIUS_LOGIN', type = 'prefilter', priority = 10, flags = 'empty,nostat,ignore_passthrough',
  callback = function(task)
    guard(task, 'login name', function()
      local user = task:get_user()
      local name = user and user:match('^' .. ('%x'):rep(8) .. '/(.+)$')
      if name then task:set_user(name) end
      local ip = task:get_from_ip()
      if user or not ip or not ip:is_valid() then
        for _, check in ipairs(ask_dns) do task:disable_symbol(check) end
      end
    end)()
  end,
})

rspamd_config:register_symbol({
  name = 'NUNTIUS_SCAN', type = 'normal', score = 0.0, flags = 'empty,nostat,ignore_passthrough',
  callback = function(task)
    guard(task, 'start of the checks', function()
      local s = { start = util.get_time() }
      task:cache_set(STATE, s)
      check_viruses(task, s)
      check_archives(task, s)
      check_office(task, s)
      s.started = true
    end)()
  end,
})

rspamd_config:register_symbol({
  name = 'NUNTIUS_VERDICT', type = 'idempotent', flags = 'empty,nostat,ignore_passthrough',
  callback = function(task)
    guard(task, 'verdict', function()
      local s = task:cache_get(STATE)
      if not s or not s.started then return later(task, 'the checks did not start') end
      if s.broken then return later(task, s.broken) end
      if s.virus then return refuse(task, 'this mail contains a virus', 'virus', s.virus, s.virus) end
      -- One from outside goes first.
      local reply = { remove_headers = { [HEADER] = 0 }, add_headers = {} }
      local answer, text = sender.verdict(task, reply)
      if answer == 'refuse' then return refuse(task, text) end
      if answer then return later(task, text) end
      if not s.clamd then return later(task, s.why or 'no answer of clamd') end
      if not s.olefy then return later(task, s.why or 'no answer of olefy') end
      local reason, finding
      answer, text, reason, finding = spam.verdict(task, sender, reply)
      if answer == 'wait' then return put_off(task) end
      if answer == 'refuse' then return refuse(task, text, reason, finding) end
      if answer then return later(task, text) end
      if s.mark then reply.add_headers[HEADER] = 'incomplete (' .. s.mark .. ')' end
      task:set_milter_reply(reply)
      log.infox(task, 'nuntius: checked%s', s.mark and ', incomplete: ' .. s.mark or '')
    end)()
  end,
})
