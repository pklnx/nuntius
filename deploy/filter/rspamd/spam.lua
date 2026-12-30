-- Nuntius, filter role: points for mail from outside, and the rule for mail that uses one of
-- our own addresses (pklnx/nuntius#165). scan.lua loads this file and asks it last, when no
-- virus was found and every check has ended. The points are in points.lua.
--
-- Mail with a login gets no points. For all other mail:
--   * One of our addresses, in the From line or as the sender, needs a proof: SPF or DKIM of
--     that domain, or a trusted sender. Without one the mail goes into the folder Junk; to an
--     alias that leads outside it is refused, because Junk is only here.
--   * A program file or something that ClamAV thinks could be a virus: into Junk too.
--   * Otherwise the points decide.
-- The mark for the store is the header X-Nuntius-Junk, the text for people X-Nuntius-Reason.
-- Lines of these names from outside are removed.
--
-- NUNTIUS_SPAM looks at the mail and asks the DNS for the name of the client and the mail
-- server of the sender's domain. An error in it delays the mail, as everywhere in the rule.
-- Without an answer of the DNS there are no points for it.
local log = require 'rspamd_logger'
local util = require 'rspamd_util'
local regexp = require 'rspamd_regexp'
local addresses = require 'rspamd_ip'

local STATE = 'nuntius_spam'
local JUNK, REASON = 'X-Nuntius-Junk', 'X-Nuntius-Reason'
local KINDS = { 'sender', 'form', 'content' }
-- Of all texts of a mail together, bytes.
local MOST_TEXT = 1048576

local points = dofile('/etc/nuntius/points.lua')
local names, known = {}, {} -- of each kind in a fixed order, and the findings that have points
for _, kind in ipairs(KINDS) do
  names[kind] = {}
  for name, number in pairs(points[kind]) do
    if type(number) ~= 'number' then error('points.lua: ' .. name .. ' is no number') end
    if name ~= 'most' then
      table.insert(names[kind], name)
      known[name] = true
    end
  end
  assert(points[kind].most, 'points.lua: no most for ' .. kind)
  table.sort(names[kind])
end
assert(points.refuse and points.junk and points.through_list, 'points.lua is not complete')

local function set(text)
  local all = {}
  for word in text:gmatch('%S+') do all[word] = true end
  return all
end
local programs, parts_of_programs, documents = set(points.programs), set(points.parts_of_programs), set(points.documents)

-- A name that points.lua does not have is an error of ours.
local function find(s, name)
  if not known[name] then error('points.lua has no ' .. name) end
  s.found[name] = true
end

-- ---- who sends --------------------------------------------------------------------

local NO_ANSWER = { ['requested record is not found'] = true, ['no records with this name'] = true }

-- Calls done with the answers, or with an empty list if there surely are none.
local function ask_dns(task, guard, kind, name, done)
  task:get_resolver():resolve(kind, {
    task = task, name = name, forced = true,
    callback = guard(task, 'answer of the DNS', function(_, _, results, err)
      if type(results) == 'table' and #results > 0 then
        done(results)
      elseif not err or NO_ANSWER[err] then
        done({})
      end
    end),
  })
end

-- Words in the names that providers give to private connections.
local dial_up = set('dsl adsl vdsl xdsl dyn dynamic dial dialin dialup dip ppp pppoe pool dhcp cable broadband')

local function check_client(task, s, guard)
  local ip = task:get_from_ip()
  if not ip or not ip:is_valid() then return end
  local helo = task:get_helo() or ''
  local literal = helo:gsub('^%[', ''):gsub('%]$', ''):gsub('^[Ii][Pp][Vv]6:', '')
  local named = (literal:find('^[%d.]+$') or literal:find(':', 1, true)) and addresses.from_string(literal)
  if named and named:is_valid() then
    if tostring(named) ~= tostring(ip) then find(s, 'wrong_name') end
  elseif not helo:find('[^.]%.[^.]') then
    find(s, 'short_name')
  end
  task:get_resolver():resolve_ptr({
    task = task, name = ip:to_string(), forced = true,
    callback = guard(task, 'answer about the client', function(_, _, results, err)
      if type(results) == 'table' and #results > 0 then
        for word in tostring(results[1]):lower():gmatch('%a+') do
          if dial_up[word] then find(s, 'dial_up') end
        end
      elseif not err or NO_ANSWER[err] then
        find(s, 'no_client_name')
      end
    end),
  })
end

-- Whether a domain can get mail: a mail server or an address.
local function check_domain(task, s, guard, domain)
  local kinds = { 'mx', 'a', 'aaaa' }
  local function ask(i)
    if i > #kinds then return find(s, 'no_mail_server') end
    ask_dns(task, guard, kinds[i], domain, function(results)
      if #results == 0 then ask(i + 1) end
    end)
  end
  ask(1)
end

-- The domains of a text with addresses, in small letters and as in the DNS.
local function add_domains(task, text, all)
  local some = false
  for name in text:gmatch('@[ \t]*([%w._\128-\255-]+)') do
    if name:find('[\128-\255]') then name = task:get_resolver():idna_convert_utf8(name) end
    name = name and tostring(name):lower():gsub('%.+$', '')
    if name and name ~= '' then all[name], some = true, true end
  end
  return some
end

-- The domains of all addresses in all From lines. Programs read odd lines in different ways,
-- so this takes too many rather than too few. The names of people do not count: they are in
-- quotes, in brackets or encoded, and much ordinary mail has an address there.
local function from_domains(task, all)
  local head = ('\n' .. tostring(task:get_raw_headers())):gsub('\r?\n([ \t])', '%1')
  for line in head:gmatch('[\r\n][Ff][Rr][Oo][Mm][ \t]*:([^\r\n]*)') do
    local text = line:gsub('\\.', ''):gsub('"[^"]*"', ' '):gsub('%b()', ' '):gsub('=%?[^?]*%?[QqBb]%?[^?]*%?=', ' ')
    if text:find('["()]') then text = line end
    if not add_domains(task, text, all) then
      -- An address that is encoded as a whole. Some programs show it.
      for _, header in ipairs(task:get_header_full('From') or {}) do
        add_domains(task, header.decoded or header.value or '', all)
      end
    end
  end
end

-- Whether one of our addresses has no proof, and whether one comes from a trusted sender.
local function own_addresses(task, sender, state)
  local all, unproved, trusted = {}, false, false
  from_domains(task, all)
  if state.domain then all[state.domain] = true else add_domains(task, state.shown or '', all) end
  for domain in pairs(all) do
    local id = sender.own(domain)
    if id and state.trusted[id] then trusted = true end
    if id and not sender.proved(state, id) then unproved = true end
  end
  return unproved, trusted
end

-- ---- what is in the mail ----------------------------------------------------------

local function check_head(task, s)
  if not task:has_header('Date') then find(s, 'no_date') end
  if not task:has_header('Message-ID') then find(s, 'no_message_id') end
  local subject = task:get_header('Subject') or ''
  if #subject >= 10 and subject:find('%u') and util.is_uppercase(subject) then find(s, 'capitals') end
end

-- Not: this network, private ones, the machine itself, and those without a router.
local function is_public(ip)
  local text = tostring(ip)
  if ip:get_version() == 6 then
    return not text:find('^::') and not text:find('^[Ff][CcDd]') and not text:find('^[Ff][Ee][89AaBb]')
  end
  local a, b = text:match('^(%d+)%.(%d+)%.')
  a, b = tonumber(a), tonumber(b)
  return a and not (a == 0 or a == 10 or a == 127 or a == 169 and b == 254 or a == 192 and b == 168
    or a == 172 and b >= 16 and b < 32 or a == 100 and b >= 64 and b < 128)
end

local function check_links(task, s)
  for _, link in ipairs(task:get_urls() or {}) do
    if link:get_flags().numeric then
      local ip = addresses.from_string(((link:get_host() or ''):gsub('^%[', ''):gsub('%]$', '')))
      if ip and ip:is_valid() and is_public(ip) then find(s, 'address_link') end
    end
  end
end

-- As in rspamd's own rule: without spaces and the signs that newsletters fill a preview with.
local visible = regexp.create_cached('/[^\\s\\p{Z}\\x{00ad}\\x{034f}\\x{200b}-\\x{200f}\\x{2060}\\x{feff}]/u')
local mixed = regexp.create_cached('/\\p{Latin}\\p{Cyrillic}\\p{Latin}/u')

local function check_texts(task, s)
  local left = MOST_TEXT
  local function look(text)
    if #text > left then text = text:sub(1, left):gsub('[\192-\255][\128-\191]*$', '') end
    left = left - #text
    if #text > 0 and mixed:match(text) then find(s, 'mixed_letters') end
  end
  look(task:get_header('Subject') or '')
  look(task:get_header('From') or '')
  for _, part in ipairs(task:get_text_parts() or {}) do
    local html = part:is_html() and part:get_html()
    if html and visible:match(html:get_invisible() or '') then find(s, 'hidden_text') end
    local text = part:get_content()
    if text and #text > 0 and left > 0 then look(tostring(text:span(1, math.min(#text, left + 1)))) end
  end
end

-- The last two endings of a file name. Windows ignores dots and spaces behind it.
local function endings(name)
  local plain = name:lower():gsub('[%s%.]+$', '')
  local before, last = plain:match('%.(%w+)%s*%.(%w+)$')
  return last or plain:match('%.(%w+)$') or '', before or ''
end

local function is_program(name)
  local last, before = endings(name)
  return programs[last] and (not parts_of_programs[last] or documents[before]) or false
end

local function archive_has_program(archive)
  local files, parts = 0, 0
  for _, file in ipairs(archive:get_files_full() or {}) do
    local name = file.name or ''
    if is_program(name) or name:lower():find('%.app/contents/') then return true end
    if name ~= '' and not name:find('[/\\]$') then
      files = files + 1
      if parts_of_programs[endings(name)] then parts = parts + 1 end
    end
  end
  return files > 0 and files == parts
end

local function check_files(task, s)
  for _, part in ipairs(task:get_parts() or {}) do
    local archive = part:is_archive() and part:get_archive()
    if programs[endings(part:get_filename() or '')] or archive and archive_has_program(archive) then find(s, 'program') end
  end
end

-- ---- the result -------------------------------------------------------------------

-- Adds up what was found, and says it for the log.
local function sum(task, s, trusted)
  local total, said = 0, {}
  local list = task:has_symbol('MAILLIST')
  for _, kind in ipairs(KINDS) do
    local number = 0
    for _, name in ipairs(names[kind]) do
      if s.found[name] or name:find('^%u') and task:has_symbol(name) then
        local value = points[kind][name]
        if list and name:find('^DMARC_') then value = value - points.through_list end
        number = number + value
        table.insert(said, name .. ' ' .. value)
      end
    end
    number = math.min(number, points[kind].most)
    -- A device that we trust sends as it can.
    if trusted and kind ~= 'content' then number = 0 end
    total = total + number
  end
  return total, table.concat(said, ', ') .. (list and ' (list)' or '') .. (trusted and ' (trusted)' or '')
end

-- As sender.verdict: 'refuse' and the text, 'later' and the reason, or nothing and the
-- changes in reply. scan has what ClamAV and olefy said.
local function verdict(task, sender, scan, reply)
  reply.remove_headers[JUNK], reply.remove_headers[REASON] = 0, 0
  local state, s = task:cache_get('nuntius_sender'), task:cache_get(STATE)
  if state.login then return end
  if not s or not s.checked then return 'later', 'the check for spam did not end' end
  if scan.phishing then find(s, 'phishing_guess') end
  if scan.macro then find(s, 'macro') end
  -- The highest weight of all links: 0.5 if the names have nothing in common.
  local link = (task:get_symbol('PHISHING') or {})[1]
  if link then find(s, (link.score or 0) > 0.5 and 'similar_link' or 'other_link') end
  local unproved, trusted = own_addresses(task, sender, state)
  if unproved then
    find(s, 'own_address')
    trusted = false
  end
  local broken, good
  for _, r in ipairs(task:get_dkim_results() or {}) do
    broken, good = broken or r.result == 'reject', good or r.result == 'allow'
  end
  if broken and not good and not task:has_symbol('MAILLIST') then find(s, 'broken_signature') end

  local total, said = sum(task, s, trusted)
  log.infox(task, 'nuntius: %s points: %s', total, said)
  if unproved then
    for _, r in ipairs(state.recipients) do
      if sender.outside_alias(r) then return 'refuse', 'the sender address could not be confirmed' end
    end
  end
  if total >= points.refuse then return 'refuse', 'this mail looks like spam' end
  local reason = scan.possible_virus and 'possible virus' or s.found.program and 'program file attached'
    or unproved and 'own address not confirmed' or total >= points.junk and 'looks like spam'
  if reason then
    reply.add_headers[JUNK] = 'yes'
    reply.add_headers[REASON] = string.format('%s (%d)', reason, total)
    log.infox(task, 'nuntius: into the folder Junk: %s', reason)
  end
end

return function(guard, sender)
  rspamd_config:register_symbol({
    name = 'NUNTIUS_SPAM', type = 'normal', score = 0.0, flags = 'empty,nostat,ignore_passthrough',
    callback = function(task)
      guard(task, 'check for spam', function()
        local s = { found = {} }
        task:cache_set(STATE, s)
        if task:get_user() then return end
        local from = (task:get_from({ 'smtp', 'orig' }) or {})[1]
        local domain = sender.split(from and from.addr)
        check_client(task, s, guard)
        if domain then check_domain(task, s, guard, domain) end
        check_head(task, s)
        check_links(task, s)
        check_texts(task, s)
        check_files(task, s)
        s.checked = true
      end)()
    end,
  })
  return { verdict = verdict }
end
