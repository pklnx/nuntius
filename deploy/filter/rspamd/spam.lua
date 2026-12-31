-- Nuntius, filter role: points for mail from outside, and the rule for mail that uses one of
-- our own addresses (pklnx/nuntius#165). scan.lua loads this file and asks it last, when no
-- virus was found and every check has ended. The points are in points.lua.
--
-- Mail with a login gets no points; it can teach the filter what normal mail is. For all
-- other mail:
--   * One of our addresses, in the From line or as the sender, needs a proof: SPF or DKIM of
--     that domain, or a trusted sender. Without one the mail goes into the folder Junk.
--   * A program file or something that ClamAV thinks could be a virus: into Junk too.
--   * Otherwise the points decide. A mail with a few of them waits at its first try: a server
--     tries again, a program that only sends spam usually does not.
-- The mark for the store is the header X-Nuntius-Junk, the text for people X-Nuntius-Reason.
--
-- Mail that goes on to another server, through an alias or to a return address
-- (pklnx/nuntius#166), leaves with our name, and Junk is only here. So whatever would go into
-- Junk is refused there, and stays() has more reasons. Every other mail gets its reason in the
-- header X-Nuntius-Stay: the edge can know an alias earlier than this server, and its second
-- pass refuses a mail with this header (deploy/edge/postfix/master.cf).
--
-- Lines of these three names from outside are removed.
--
-- What block lists say, if the operator has switched one on, comes from lists.lua.
--
-- NUNTIUS_SPAM looks at the mail and asks the DNS for the name of the client and the mail
-- server of the sender's domain. An error in it delays the mail, as everywhere in the rule.
-- Without an answer of the DNS there are no points for it. The gate's proof has no client
-- address, and nobody is asked about it.
--
-- rspamd checks all mails in one process. So no pattern here may need more than a time that
-- grows with the length of the text: at the end of a text use cut(), not a pattern with "$"
-- behind a repetition, and no %b.
local log = require 'rspamd_logger'
local util = require 'rspamd_util'
local regexp = require 'rspamd_regexp'
local addresses = require 'rspamd_ip'

local learn = dofile('/etc/nuntius/learn.lua')
local lists -- lists.lua, which needs functions of this file

local STATE, SCAN, TEACH = 'nuntius_spam', 'nuntius_scan', 'nuntius_teach'
local JUNK, REASON, STAY, FORWARDED = 'X-Nuntius-Junk', 'X-Nuntius-Reason', 'X-Nuntius-Stay', 'X-Nuntius-Forwarded'
local OWN, SPAM = 'own address not confirmed', 'looks like spam'
local KINDS = { 'sender', 'form', 'content', 'lists' }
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
assert(points.refuse and points.junk and points.delay and points.through_list, 'points.lua is not complete')
for name, number in pairs(points.through_list) do assert(known[name] and type(number) == 'number', 'points.lua: through_list') end

for _, name in ipairs({ 'BAYES_SPAM', 'BAYES_HAM' }) do assert(type(points.learned[name]) == 'number', 'points.lua: learned') end

local function set(text)
  local all = {}
  for word in text:gmatch('%S+') do all[word] = true end
  return all
end
local programs, parts_of_programs, documents = set(points.programs), set(points.parts_of_programs), set(points.documents)

-- Removes from the end what the pattern (of one sign, with ^) finds there.
local function cut(text, pattern)
  local e = #text
  while e > 0 and text:find(pattern, e) do e = e - 1 end
  return text:sub(1, e)
end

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

local function check_client(task, s, guard, ip)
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

-- A name as in the DNS, or nil if it is none: the conversion leaves some signs in it.
local function in_dns(task, name)
  if name:find('[\128-\255]') then
    if not util.is_valid_utf8(name) then return end
    name = tostring(task:get_resolver():idna_convert_utf8(name) or '')
  end
  name = name:lower():gsub('%.+', '.'):gsub('^%.', ''):gsub('%.$', '') -- without a dot too many
  return name:match('^[%w._-]+$')
end

-- Looks at every @ in a text and adds the name behind it, in small letters and as in the
-- DNS. Returns whether each was plain: a name directly behind the @ or after blanks, with a
-- plain end. Programs read all else in different ways, so nothing is removed or repaired here.
local function add_domains(task, text, all)
  local plain = true
  local function add(name)
    name = in_dns(task, name)
    if name then all[name] = true else plain = false end
  end
  for i in text:gmatch('@()') do
    local name, e = text:match('^[ \t]*([%w._\128-\255-]+)()', i)
    if name then
      add(name)
      -- Blanks beside a dot can belong to the name. Without a dot there it has ended.
      for n = 1, 10 do
        local more, after = text:match('^[ \t]+([%w._\128-\255-]+)()', e)
        if not more or not (name:find('%.$') or more:find('^%.')) then break end
        name, e = name .. more, after
        add(name)
        if n == 10 then plain = false end
      end
      -- A simple comment in front of the address in < > is plain too.
      e = text:match('^[ \t]*%([^()"\\]*%)[ \t]*()<', e) or e
      local ends, after = text:match('^([ \t<>,;"\'%)%]]+)()', e)
      local sign = after and text:sub(after, after) or ''
      if not ends then
        plain = plain and e > #text
      elseif sign == '.' or not ends:find('[<>,;]') and sign:find('^[(\\]')
        or not ends:find('[ \t<>,;]') and sign:find('^[%w_\128-\255-]') then
        plain = false
      end
    else
      plain = false
    end
  end
  return plain
end

-- The domains of all From lines. sender.lua reads a line that has only one meaning. Programs
-- read others in different ways, so then every name behind an @ counts, also in the names of
-- people: too many rather than too few. Returns whether every line had one meaning, and
-- whether one can hide an address: it is too long, has a single CR in it, an @ that is not
-- plain, or an encoded word that rspamd could not read.
local function from_domains(task, sender, all)
  local head = task:get_raw_headers()
  if #head > sender.most_head then return false, true end
  head = ('\n' .. tostring(head)):gsub('\r\n', '\n'):gsub('[\r\n]([ \t])', '%1')
  local lines, odd, hides = 0, false, false
  for line, e in head:gmatch('[\r\n]([Ff][Rr][Oo][Mm][ \t]*:[^\r\n]*)()') do
    if head:find('^\r+[^\r\n]', e) then hides = true end
    if #line > sender.most_from then return false, true end
    lines = lines + 1
    -- An encoded word that is not whole: programs that decode first read another line.
    local rest = line:gsub('=%?[^?%s]+%?[QqBb]%?[^?%s()<>,;:"\\]*%?=', '')
    local whole = not rest:find('=?', 1, true) and not rest:find('?=', 1, true)
    local domain = whole and sender.from_domain(line)
    if domain then
      all[in_dns(task, domain) or domain] = true
    else
      odd = true
      if not add_domains(task, line, all) then hides = true end
    end
  end
  if odd then
    for _, header in ipairs(task:get_header_full('From') or {}) do
      local text = header.decoded or header.value or ''
      if not add_domains(task, text, all) or text:find('=?', 1, true) then hides = true end
    end
  end
  return not odd and lines == 1, hides
end

-- rspamd asks for the DMARC record only if it reads exactly one address in From. If there are
-- several, or its domain is not one that we read, SPF or DKIM must have confirmed the domain of each.
local function several_from(task, state, all)
  local from = task:get_from({ 'mime', 'orig' }) or {}
  local asked = from[1] and not from[2] and in_dns(task, from[1].domain or '')
  if asked and all[asked] then return false end
  for domain in pairs(all) do
    if not state.confirmed_domains[domain] then return true end
  end
  return false
end

-- What is wrong with our addresses: nil, 'unproved', or 'later' if only the DNS could not say
-- it. Whether one comes from a trusted sender. And the first for the other names beside the mail
-- server's, which count only for mail that goes on.
local function own_addresses(task, sender, state, s)
  local all, wrong, trusted, beside, waits = {}, nil, false, nil, {}
  local clear, hides = from_domains(task, sender, all)
  if hides then wrong = 'unproved' end
  if not clear and several_from(task, state, all) then find(s, 'several_from') end
  if state.domain then
    all[state.domain] = true
  elseif not add_domains(task, state.shown or '', all) then
    wrong = 'unproved'
  end
  for domain in pairs(state.temporary) do waits[sender.own(domain) or ''] = true end
  for domain in pairs(all) do
    local id = sender.own(domain)
    if id and state.trusted[id] then trusted = true end
    if id and not sender.proved(state, id) then wrong = wrong ~= 'unproved' and waits[id] and 'later' or 'unproved' end
    if not id and sender.beside_us(domain) and not state.confirmed_domains[domain] then
      beside = beside ~= 'unproved' and (state.temporary[domain] or state.unanswered[domain]) and 'later' or 'unproved'
    end
  end
  return wrong, trusted, beside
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

-- The last two endings of a file name, without dots and white space behind it: Windows
-- ignores some of them, and people see none. The bytes are those of such signs in UTF-8.
local function endings(name)
  local plain = cut(name:lower(), '^[%s%c%.\194\160\226\128-\143\175]')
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

-- Whether an attached file is one, by its name. A name such as "Buchung bei example.com" is
-- no file ending: Windows starts such a file only if it begins as a program.
local function is_program_file(part, name)
  local last, before = endings(name)
  if last ~= 'com' or documents[before] then return programs[last] end
  local text = part:get_content()
  return text and #text > 1 and tostring(text:span(1, 2)) == 'MZ'
end

local function check_files(task, s)
  for _, part in ipairs(task:get_parts() or {}) do
    local archive = part:is_archive() and part:get_archive()
    -- The name can stand in two places, and programs differ in which one they take.
    local _, _, type_has = part:get_type_full()
    if is_program_file(part, part:get_filename() or '') or is_program_file(part, (type_has or {}).name or '')
      or archive and archive_has_program(archive) then find(s, 'program') end
  end
end

-- ---- the result -------------------------------------------------------------------

-- The points for the words of the mail: more the surer Bayes is, which says it from 0 to 1.
local function learned(task, said)
  local total = 0
  for name, most in pairs(points.learned) do
    local symbol = (task:get_symbol(name) or {})[1]
    local number = symbol and math.floor(most * math.min(1, math.abs(symbol.score or 0)) + 0.5) or 0
    if number ~= 0 then table.insert(said, name .. ' ' .. number) end
    total = total + number
  end
  return total
end

-- Adds up what was found, and says it for the log.
local function sum(task, s, trusted)
  local total, said, sent = 0, {}, 0
  local list = task:has_symbol('MAILLIST')
  for _, kind in ipairs(KINDS) do
    local number = 0
    for _, name in ipairs(names[kind]) do
      if s.found[name] or name:find('^%u') and task:has_symbol(name) then
        local value = points[kind][name]
        if list then value = points.through_list[name] or value end
        number = number + value
        table.insert(said, name .. ' ' .. value)
      end
    end
    number = math.min(number, points[kind].most)
    -- A device that we trust sends as it can.
    if trusted and (kind == 'sender' or kind == 'form') then number = 0 end
    total = total + number
    if kind == 'sender' then sent = number end
  end
  -- Normal words take nothing away from what is wrong with the sender: everybody can write them.
  total = math.max(sent, total + learned(task, said))
  return total, table.concat(said, ', ') .. (list and ' (list)' or '') .. (trusted and ' (trusted)' or '')
end

-- Whether this mail was here before and went on to another server: the second pass of the edge
-- writes the name of the mail server into it.
local function was_here(task, name)
  for _, header in ipairs(task:get_header_full(FORWARDED) or {}) do
    if (header.value or ''):lower():match('%S+') == name then return true end
  end
  return false
end

-- Why a mail must not go on to another server, or nil. And whether that can be different at the
-- next try. junk is the reason for the folder Junk. A mail that comes back to us has our own
-- return address as its sender, so was_here goes first: it names the cause.
local function stays(task, sender, state, junk, unproved, beside)
  local name = sender.mail_name()
  if not name then return 'the filter does not know the name of the mail server yet', true end
  if was_here(task, name) then return 'it was already forwarded once', false end
  if junk then return junk, junk == OWN and unproved == 'later' end
  if beside then return OWN, beside == 'later' end
  if state.sender ~= '' and not state.confirmed then
    return 'neither SPF nor DKIM confirms the sender', state.may_change
  end
end

-- What is wrong with a mail from outside, in s: once, after all checks. scan has what ClamAV and
-- olefy said.
local function judge(task, sender, scan, state, s)
  if scan.phishing then find(s, 'phishing_guess') end
  if scan.macro then find(s, 'macro') end
  for name in pairs(lists.found(task)) do find(s, name) end
  -- The highest weight of all links: 0.5 if the names have nothing in common.
  local link = (task:get_symbol('PHISHING') or {})[1]
  if link then find(s, (link.score or 0) > 0.5 and 'similar_link' or 'other_link') end
  local unproved, trusted, beside = own_addresses(task, sender, state, s)
  if unproved then
    find(s, 'own_address')
    trusted = false
  end
  -- Nor does it matter from which address it comes.
  if trusted then s.found.listed_address, s.found.listed_dial_up = nil, nil end
  local broken, good
  for _, r in ipairs(task:get_dkim_results() or {}) do
    broken, good = broken or r.result == 'reject', good or r.result == 'allow'
  end
  if broken and not good and not task:has_symbol('MAILLIST') then find(s, 'broken_signature') end

  local total, said = sum(task, s, trusted)
  log.infox(task, 'nuntius: %s points: %s', total, said)
  s.total, s.list = total, total .. ' points: ' .. said
  s.reason = scan.possible_virus and 'possible virus' or s.found.program and 'program file attached'
    or unproved and OWN or total >= points.junk and SPAM or nil
  s.stay, s.again = stays(task, sender, state, s.reason, unproved, beside)
end

-- Whether a mail waits at its first try. Not one of a mailing list whose server is confirmed: many
-- of those have the points for what the list changed.
local function is_doubtful(task, state, s)
  return not s.reason and s.total >= points.delay and not (state.confirmed and task:has_symbol('MAILLIST'))
end

-- Asks whether a mail was here before. For a confirmed sender any of its servers may try again:
-- a large provider has many. Otherwise it must be the same network.
local function put_off(task, guard, state, s)
  local ip = task:get_from_ip()
  if not ip or not ip:is_valid() then return end
  local from = state.confirmed and 'confirmed' or tostring(ip:apply_mask(ip:get_version() == 6 and 64 or 24))
  learn.delay(task, state.sender, state.recipients, from, guard(task, 'answer about the delay', function(wait) s.wait = wait end))
end

-- Whether a mail with a login may teach what normal mail is: it was checked as a whole, nothing
-- was found, it leaves for another server, and its From line is clear. Mail that stays here is
-- left out, because people pass spam on to the one who looks after the server.
local function is_example(task, sender, scan, state)
  if state.refuse or state.why or not state.checked or not state.finished or state.asked then return false end
  if not scan.started or scan.broken or not scan.clamd or not scan.olefy then return false end
  if scan.virus or scan.mark or scan.possible_virus or scan.phishing or scan.macro then return false end
  if task:has_symbol('BAYES_SPAM') or not sender.elsewhere(state.recipients) then return false end
  return (from_domains(task, sender, {}))
end

-- As sender.verdict: 'refuse' and the text, 'later' and the reason, or nothing and the
-- changes in reply. After a refusal also the reason and the finding for the quarantine.
local function verdict(task, sender, reply)
  for _, name in ipairs({ JUNK, REASON, STAY }) do reply.remove_headers[name] = 0 end
  local state, s = task:cache_get('nuntius_sender'), task:cache_get(STATE)
  if state.login then return end
  if not s or not s.checked or not s.judged then return 'later', 'the check for spam did not end' end
  local reason, stay = s.reason, s.stay
  if stay and sender.leaves(state.recipients) then
    if s.again then return 'later', 'it goes to another server, but: ' .. stay end
    return 'refuse', 'not forwarded to another server: ' .. stay, stay == SPAM and 'spam' or 'rule', stay == SPAM and s.list or stay
  end
  if s.total >= points.refuse then return 'refuse', 'this mail looks like spam', 'spam', s.list end
  if s.wait then return 'wait' end
  if stay then
    reply.add_headers[STAY] = stay
    log.infox(task, 'nuntius: not for other servers: %s', stay)
  end
  if reason then
    reply.add_headers[JUNK] = 'yes'
    reply.add_headers[REASON] = string.format('%s (%d)', reason, s.total)
    log.infox(task, 'nuntius: into the folder Junk: %s', reason)
  end
end

return function(guard, sender)
  lists = dofile('/etc/nuntius/lists.lua')(sender, { in_dns = in_dns, is_public = is_public })
  dofile('/etc/nuntius/status.lua')(lists.states)
  rspamd_config:register_symbol({
    name = 'NUNTIUS_SPAM', type = 'normal', score = 0.0, flags = 'empty,nostat,ignore_passthrough',
    callback = function(task)
      guard(task, 'check for spam', function()
        local s = { found = {} }
        task:cache_set(STATE, s)
        if task:get_user() then return end
        local from = (task:get_from({ 'smtp', 'orig' }) or {})[1]
        local domain = sender.split(from and from.addr)
        local ip = task:get_from_ip()
        if ip and ip:is_valid() then
          check_client(task, s, guard, ip)
          if domain then check_domain(task, s, guard, domain) end
        end
        check_head(task, s)
        check_links(task, s)
        check_texts(task, s)
        check_files(task, s)
        s.checked = true
      end)()
    end,
  })
  -- After NUNTIUS_CONFIRMED: of postfilters the lowest priority runs first. rspamd learns after all
  -- postfilters, if the classifier's function in
  -- rspamd.conf finds the word that stands under TEACH.
  rspamd_config:register_symbol({
    name = 'NUNTIUS_POINTS', type = 'postfilter', priority = 6, flags = 'empty,nostat,ignore_passthrough',
    callback = function(task)
      guard(task, 'points', function()
        local scan, state, s = task:cache_get(SCAN), task:cache_get('nuntius_sender'), task:cache_get(STATE)
        if state.login then
          if is_example(task, sender, scan, state) then
            learn.teach(task, task:get_user(), guard(task, 'answer about teaching', function(yes)
              if yes then task:cache_set(TEACH, 'ham') end
            end))
          end
          return
        end
        -- NUNTIUS_VERDICT refuses these or lets them wait before it looks at the points.
        if not scan.started or scan.broken or scan.virus or state.refuse or not scan.clamd or not scan.olefy then return end
        judge(task, sender, scan, state, s)
        if is_doubtful(task, state, s) then put_off(task, guard, state, s) end
        s.judged = true
      end)()
    end,
  })
  return { verdict = verdict, endings = endings }
end
