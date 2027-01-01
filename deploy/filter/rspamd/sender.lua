-- Nuntius, filter role: who sends a mail (pklnx/nuntius#163). scan.lua loads this file and
-- has the last word; without it, or if it is empty or broken, rspamd does not start.
--
-- With a login (Postfix names it; ports 465 and 587):
--   * The From line holds exactly one plain address, of the sender's domain. If the sender
--     is empty, of the login's domain. Otherwise 554.
--   * A domain that has a DKIM key in filter.json is signed for, also while sending is off:
--     the edge can know earlier than this server that it is on. Mail that has no signature
--     goes on only if its domain does not send and everybody is here. Otherwise 451.
-- Without a login:
--   * Never signed, whatever address it comes from.
--   * The sender is confirmed if SPF passes for its domain, a valid DKIM signature is of
--     that domain or of one above it, or the mail comes from a trusted sender of it. If not, the mail
--     gets the empty sender, so that nobody writes a notice to it, and the header
--     X-Nuntius-Sender has the old one.
--   * 451 only if our own resolver does not answer. A sender's broken DNS means "not
--     confirmed".
--
-- spam.lua uses what this file returns and, after NUNTIUS_CONFIRMED, task:cache_get('nuntius_sender'):
-- `login` (true or nil), `confirmed` (true or nil, for the sender), `confirmed_domains` (a set:
-- the domains that SPF or DKIM has shown, also when the sender is empty), `temporary` (a set:
-- the domains whose SPF or DKIM record got an error or no answer, as far as they matter for the
-- sender or are ours), `unanswered` (the same for the DKIM record of any domain) and `may_change`
-- (true if the sender is not confirmed because of such an error). A later rule is a postfilter
-- with a priority below 5.
local log = require 'rspamd_logger'
local ucl = require 'ucl'
local spf = require 'rspamd_spf'
local rsa = require 'rspamd_rsa_privkey'
local addresses = require 'rspamd_ip'
local util = require 'rspamd_util'
local bit = require 'bit'

local cfg = rspamd_config:get_all_opt('nuntius')
local STATE = 'nuntius_sender'
local HEADER = 'X-Nuntius-Sender'
local FROM_TEXT = 'the From line must hold one address of the domain of the sender'
local TWICE_TEXT = 'the mail must not have the same header line twice: '
-- If a mail has two lines of one of these, rspamd says "signed" and breaks the signature on
-- purpose. The list is inside rspamd's program: filter-test.sh compares the two.
local ONCE = { 'To', 'Cc', 'Subject', 'Message-ID' }

-- ---- what control says: filter.json, written by the agent -------------------------

local data -- nil until the file was read once
local unusable -- the worker started with a file that cannot be used, so mail waits

-- Whether a name is this domain or one below it.
local function within(name, domain) return ('.' .. name):sub(-#domain - 1) == '.' .. domain end

-- The domain above the mail name counts as ours too, if somebody can own it: of
-- mail.example.org that is example.org, of example.org none.
local function above(name)
  local parent, owned = name:match('^[^.]+%.(.+)$'), util.get_tld(name)
  if parent and owned ~= name and within(parent, owned) then return parent end
end

-- Builds everything before it returns, so a file that cannot be used changes nothing.
local function read(text)
  local parser = ucl.parser()
  local ok, err = parser:parse_string(text)
  local file = ok and parser:get_object()
  if type(file) ~= 'table' or file.version ~= 1 then error(err or 'not version 1', 0) end
  local new = { own = {}, names = {}, trusted = {}, sends = {}, keys = {}, outside = {} }
  local domains = {}
  for _, d in ipairs(file.domains) do
    domains[d.id] = d
    new.own[d.name], new.sends[d.name] = d.id, d.active and d.sending
  end
  for _, a in ipairs(file.alias_domains) do
    new.own[a.name], new.sends[a.name] = a.domain_id, a.active and domains[a.domain_id].active and a.sending
  end
  for _, k in ipairs(file.dkim_keys) do
    -- rspamd writes a key that it cannot load into its log, at every mail. So none may get
    -- there: the last good file stays in use.
    local pem = k.private_key
    if type(pem) ~= 'string' or not pem:find('^%-%-%-%-%-BEGIN PRIVATE KEY%-%-%-%-%-\n') or not rsa.load_pem(pem) then
      error('the DKIM key of ' .. k.domain .. ' cannot be read', 0)
    end
    new.keys[k.domain] = { selector = k.selector, key = pem }
  end
  for _, a in ipairs(file.external_aliases) do new.outside[a.local_part .. '@' .. a.domain_id] = true end
  if (file.mail_name or '') ~= '' then
    local parent = above(file.mail_name)
    new.names[file.mail_name] = true
    if parent then new.names[parent] = true end
    new.mail_name, new.registered = file.mail_name, util.get_tld(file.mail_name)
  end
  for _, t in ipairs(file.trusted_senders or {}) do
    local net, bits = t.network:match('^([%x:.]+)/(%d+)$')
    net = net and addresses.from_string(net)
    net = net and net:is_valid() and net:apply_mask(tonumber(bits))
    if not net then error('the trusted sender ' .. t.network .. ' cannot be read', 0) end
    new.trusted[t.domain_id] = new.trusted[t.domain_id] or {}
    table.insert(new.trusted[t.domain_id], { version = net:get_version(), bits = tonumber(bits), net = tostring(net) })
  end
  return new, #file.domains + #file.alias_domains, #file.dkim_keys
end

local function take(text)
  local ok, new, names, keys = pcall(read, text)
  if not ok then return log.errx(rspamd_config, 'nuntius: filter.json is not used: %s', new) end
  data, unusable = new, nil
  log.infox(rspamd_config, 'nuntius: filter.json: %s domains, %s keys', names, keys)
end

rspamd_config:add_map({
  type = 'callback', url = cfg.data, description = 'the domains and DKIM keys of Nuntius', callback = take,
})

-- rspamd replaces a worker that has died with a new copy of its main process. That one has read the
-- file only at its own start, and the new worker does not notice that it is old. So the worker
-- reads the file itself, before its first mail.
rspamd_config:add_on_load(function(_, _, worker)
  if worker:get_name() ~= 'rspamd_proxy' then return end
  data = nil
  local text
  local file, err, code = io.open(cfg.data)
  if code == 2 then return end -- no such file: this server has no data yet
  unusable = true
  if file then
    text, err = file:read('*a')
    file:close()
  end
  if text then take(text) else log.errx(rspamd_config, 'nuntius: filter.json is not used: %s', err) end
end)

-- ---- addresses --------------------------------------------------------------------

-- Which of our domains a name belongs to: its id, the name itself if it is that of the mail
-- server or the domain above it, or nil. Also nil while filter.json was not read.
local function own(domain) return data and (data.own[domain] or data.names[domain] and domain) or nil end

-- The name of the mail server, or nil if control has not said it.
local function mail_name() return data and data.mail_name end

-- Whether a name is in the domain that somebody registered for the name of the mail server: of
-- mail.example.org every name in example.org. A mail that we pass on leaves with the mail
-- server's name as the sender, and by the rules of DMARC the next server takes that as a proof
-- for all of them.
local function beside_us(domain) return mail_name() ~= nil and within(domain, data.registered) end

-- The ids of our domains for which the client is a trusted sender.
local function trusted(ip)
  local ids = {}
  if not data or not ip or not ip:is_valid() then return ids end
  for id, networks in pairs(data.trusted) do
    for _, n in ipairs(networks) do
      if n.version == ip:get_version() and tostring(ip:apply_mask(n.bits)) == n.net then ids[id] = true end
    end
  end
  return ids
end

-- Whether a mail is really from one of our domains (what own() says): under any of its names.
local function proved(s, id)
  if s.trusted[id] then return true end
  for domain in pairs(s.confirmed_domains) do
    if own(domain) == id then return true end
  end
  return false
end

-- The domain and the name of an address of the SMTP commands. nil: not readable in one way. One
-- dot at the end of the domain goes, as in Postfix and at the edge. rspamd has already done that;
-- here it is the second lock.
local function split(text)
  local name, domain = (text or ''):match('^([^%s%c"()<>,;:@\\%[%]]+)@([%w.-]+)$')
  if name then return domain:lower():gsub('%.$', ''), name:lower() end
end

-- Whether mail to this address leaves, itself or through an alias: every spelling that the
-- edge accepts (parseRecipient in internal/edgereplica). An address that is not readable
-- here counts as outside.
local function leads_outside(text)
  local domain, name = split(text)
  local id = domain and data.own[domain]
  return not id or data.outside[name:match('^[^+]*') .. '@' .. id] == true
end

-- Whether an address is an alias of ours that leads outside, also in part.
local function outside_alias(text)
  local domain = split(text)
  return domain ~= nil and data ~= nil and data.own[domain] ~= nil and leads_outside(text)
end

-- Whether mail to this address goes on to another server: through an alias, or because it is a
-- return address of a mail that we passed on (internal/edgereplica/forward.go). No mailbox and
-- no alias has such a name, so it counts at every domain and also without filter.json. rspamd
-- has taken the quotes off.
local function goes_on(text) return outside_alias(text) or text:lower():find('^srs0=') ~= nil end

-- The same for one of these recipients. rspamd leaves an address out that it cannot read, such
-- as one with two dots in its name. It can be a return address, so a mail without any readable
-- recipient counts as one that goes on.
local function leaves(recipients)
  for _, r in ipairs(recipients) do
    if goes_on(r) then return true end
  end
  return #recipients == 0
end

-- Whether one of these recipients is at another server, by its address alone.
local function elsewhere(recipients)
  for _, r in ipairs(recipients) do
    local domain = split(r)
    if domain and not own(domain) then return true end
  end
  return false
end

-- The domain of the one address of a From line, or nil. This does not use rspamd's own
-- reading of addresses, which changes between versions. Whatever two programs could read in
-- two ways gives nil: a group, a second address, also as a name without quotes, a quoted
-- name in the address, spaces or comments inside it, an encoded word in it, and comments
-- with a comment, a quote or a backslash in them. Bare brackets beside a quoted part or an
-- encoded word are allowed only if there is no @ around the address.
local WORD = '[^%s%c"()<>,;:@\\%[%]]+'
local ADDRESS = '(' .. WORD .. ')@([%w.-]+)'
-- Of one From line and of all header lines, bytes. More is not read: no mail program writes it.
local MOST_FROM = 4096
local MOST_HEAD = 1048576

-- Whether a text has an @, also inside its encoded words. One that cannot be decoded, or
-- that programs could decode in two ways, counts as yes.
local function has_at(text)
  local unclear = text:find('@', 1, true)
  local rest = text:gsub('=%?([^?]*)%?([QqBb])%?([^?]*)%?=', function(charset, how, word)
    charset = charset:gsub('%*.*$', '')
    if how:lower() == 'q' then
      if word:gsub('=%x%x', ''):find('=', 1, true) then unclear = true end
      word = word:gsub('_', ' '):gsub('=(%x%x)', function(hex) return string.char(tonumber(hex, 16)) end)
    else
      if not word:find('^[%w+/]*=?=?$') then unclear = true end
      word = tostring(util.decode_base64(word) or '')
    end
    -- Not UTF-7, UTF-16 and others in which the bytes of ASCII mean something else.
    local probe = '+AEA-&AEA-'
    if tostring(util.to_utf8(probe, charset)) ~= probe then unclear = true end
    local decoded = tostring(util.to_utf8(word, charset) or '@')
    -- The first is what stands for a wrong byte.
    if decoded:find('\239\191\189', 1, true) or decoded:find('[%z\1-\31\127@]') or decoded:find('=?', 1, true) then unclear = true end
    return ''
  end)
  return unclear or rest:find('=?', 1, true) ~= nil
end

local function from_domain(line)
  if #line > MOST_FROM then return end
  line = line:gsub('^[^:]*:', ''):gsub('\r?\n$', ''):gsub('\r?\n([ \t])', '%1')
  if line:find('[%z\1-\8\10-\31\127]') then return end
  local i, name, mailbox, domain, brackets, plain = 1, false, nil, nil, false, true
  local around -- the line without the address
  while true do
    i = line:match('^[ \t]*()', i)
    if i > #line then
      if not domain or brackets and not plain and has_at(around) then return end
      return domain:lower()
    end
    local c, after = line:sub(i, i), nil
    if c == '(' then
      after = line:match('^%([^()"\\]*%)()', i)
    elseif domain then
      return -- something behind the address
    elseif c == '<' then
      mailbox, domain, after = line:match('^<' .. ADDRESS .. '>()', i)
    elseif c == '"' then
      after = i + 1
      repeat
        after = line:match('^[^"\\]*()', after)
        local pair = line:sub(after, after) == '\\'
        after = after + (pair and 2 or 1)
      until not pair
      if after > #line + 1 then return end
      name, plain = true, false
    else
      if not name then mailbox, domain, after = line:match('^' .. ADDRESS .. '()', i) end
      if not after then
        -- Brackets are common in names, such as "[Shop] Ann".
        local word
        word, after = line:match('^([^%s"()<>,;:@\\]+)()', i)
        name, brackets = true, brackets or (word or ''):find('[%[%]]') ~= nil
        plain = plain and not (word or ''):find('=?', 1, true)
      end
    end
    if not after then return end
    if mailbox and mailbox:find('=?', 1, true) then return end
    if domain and not around then around = line:sub(1, i - 1) .. ' ' .. line:sub(after) end
    i = after
  end
end

-- ---- the checks -------------------------------------------------------------------

-- The From line as it came, or nil if there is not exactly one. "From :" counts too, and
-- one behind a single CR: some programs read these as one.
local function one_from(task)
  local lines, head = {}, task:get_raw_headers()
  if #head > MOST_HEAD then return end
  for line in ('\n' .. tostring(head)):gmatch('[\r\n]([Ff][Rr][Oo][Mm][ \t]*:[^\n]*)') do table.insert(lines, line) end
  local froms = task:get_header_full('From') or {}
  return #lines == 1 and #froms == 1 and froms[1].raw or nil
end

local function check_login(task, s, user)
  local line = one_from(task)
  local from = line and from_domain(line)
  -- For an empty sender the login decides. NUNTIUS_LOGIN has cut the edge's prefix.
  local domain = split(s.sender ~= '' and s.sender or user)
  if s.sender == '' and domain and from and from ~= domain then
    -- Nobody logs in with an alias domain, so From may also be one of the login's domain.
    if not data then
      s.why = 'filter.json was not read yet'
      return
    end
    local id = data.own[domain]
    if id and data.own[from] == id then domain = from end
  end
  if not domain or from ~= domain then
    s.refuse = FROM_TEXT
    return
  end
  if not data then
    s.why = 'filter.json was not read yet'
    return
  end
  local key = data.keys[domain]
  if key then
    local twice = {}
    for _, name in ipairs(ONCE) do
      if #(task:get_header_full(name) or {}) > 1 then table.insert(twice, name) end
    end
    if #twice > 0 then
      s.refuse = TWICE_TEXT .. table.concat(twice, ', ')
      return
    end
    local ok = rspamd_plugins.dkim.sign(task, { domain = domain, selector = key.selector, rawkey = key.key })
    if ok ~= true then
      s.why = 'no signature could be made for ' .. domain
    else
      log.infox(task, 'nuntius: signed for %s', domain)
    end
    return
  end
  if data.sends[domain] then
    s.why = 'there is no DKIM key for ' .. domain
    return
  end
  -- rspamd leaves an address out that it cannot read. The edge accepts none like that.
  if #s.recipients == 0 then s.why = 'no recipient is readable' end
  for _, r in ipairs(s.recipients) do
    if leads_outside(r) then
      s.why = 'sending is off for ' .. domain .. ', but a recipient is outside'
      return
    end
  end
end

-- Sets s.confirmed_domains from SPF, or s.temporary (a set of domains).
local wrong = bit.bor(spf.flags.temp_fail, spf.flags.perm_fail, spf.flags.na, spf.flags.plusall)
local function ask_spf(task, s, guard)
  local ip = task:get_from_ip()
  if not s.domain or not ip or not ip:is_valid() then return end
  s.asked = true
  spf.resolve(task, guard(task, 'answer of SPF', function(record, flags)
    flags = flags or 0
    if bit.band(flags, spf.flags.temp_fail) ~= 0 then
      s.temporary[s.domain] = true
    elseif record and bit.band(flags, wrong) == 0 then
      -- An error that rspamd reports counts, also when the address was found. It steps over
      -- a word that it does not know.
      local found, policy = record:check_ip(ip)
      if found and policy == spf.policy.pass then s.confirmed_domains[s.domain] = true end
    end
    s.asked = nil
  end))
end

-- A sender's broken name server and our own broken resolver look the same. So ask ours for
-- the name servers of "arpa", which only the root servers know: it has asked them, or it
-- has no way out. (rspamd cannot ask for the name "." itself.)
local function ask_resolver(task, s, guard)
  s.asked = true
  task:get_resolver():resolve_ns({
    task = task, name = 'arpa', forced = true,
    callback = guard(task, 'answer of the resolver', function(_, _, results)
      if type(results) ~= 'table' or #results == 0 then s.why = 'our resolver does not answer' end
      s.asked = nil
    end),
  })
end

-- Whether a signature of this domain confirms a sender: of the same domain or of one above it.
-- A web server often writes as www@web1.example.org, signed for example.org.
local function signs_for(domain, s)
  return s.domain ~= nil and (domain == s.domain or domain:find('.', 1, true) ~= nil and within(s.domain, domain))
end

local function confirm(task, s, guard)
  for _, r in ipairs(task:get_dkim_results() or {}) do
    local domain = (r.domain or ''):lower()
    if r.result == 'allow' then
      s.confirmed_domains[domain] = true
      s.signed = s.signed or signs_for(domain, s)
    elseif r.result == 'tempfail' then
      s.unanswered[domain] = true
      if signs_for(domain, s) or own(domain) then s.temporary[domain] = true end
    end
  end
  s.confirmed = s.domain and (s.confirmed_domains[s.domain] or s.signed or s.trusted[own(s.domain) or ''])
  local open
  for domain in pairs(s.temporary) do
    local id = own(domain)
    open = open or not (signs_for(domain, s) and s.confirmed or id and proved(s, id))
    s.may_change = s.may_change or not s.confirmed and signs_for(domain, s)
  end
  if open then ask_resolver(task, s, guard) end
end

-- What scan.lua asks at the end: 'refuse' and the text for the sender, 'later' and the
-- reason for the log, or nothing. Then the changes are in reply.
local function verdict(task, reply)
  if unusable then return 'later', 'filter.json cannot be used' end
  local s = task:cache_get(STATE)
  if s and s.refuse then return 'refuse', s.refuse end
  if not s or not s.checked or not s.finished or s.asked then return 'later', 'the check of the sender did not end' end
  if s.why then return 'later', s.why end
  reply.remove_headers[HEADER] = 0
  if s.login or s.confirmed then return end
  -- Also if rspamd saw no sender: it could be one that it cannot read.
  reply.change_from = ''
  if s.sender ~= '' then
    reply.add_headers[HEADER] = s.shown
    log.infox(task, 'nuntius: the sender is not confirmed')
  end
end

return function(guard)
  rspamd_config:register_symbol({
    name = 'NUNTIUS_SENDER', type = 'normal', score = 0.0, flags = 'empty,nostat,ignore_passthrough',
    callback = function(task)
      guard(task, 'check of the sender', function()
        local user = task:get_user()
        local from = (task:get_from({ 'smtp', 'orig' }) or {})[1]
        local s = { login = user and true, sender = from and from.addr or '', confirmed_domains = {}, temporary = {}, unanswered = {}, recipients = {} }
        s.shown = from and (from.raw or from.addr):gsub('^<(.*)>$', '%1'):gsub('%c', '?'):sub(1, 320)
        task:cache_set(STATE, s)
        for _, r in ipairs(task:get_recipients({ 'smtp', 'orig' }) or {}) do table.insert(s.recipients, r.addr or '') end
        s.trusted = trusted(not user and task:get_from_ip())
        if user then check_login(task, s, user) else
          s.domain = split(s.sender)
          ask_spf(task, s, guard)
        end
        s.checked = true
      end)()
    end,
  })
  -- After all answers of the symbol before and of rspamd's own check of DKIM.
  rspamd_config:register_symbol({
    name = 'NUNTIUS_CONFIRMED', type = 'postfilter', priority = 5, flags = 'empty,nostat,ignore_passthrough',
    callback = function(task)
      guard(task, 'confirmation of the sender', function()
        local s = task:cache_get(STATE)
        if not s.login then confirm(task, s, guard) end
        s.finished = true
      end)()
    end,
  })
  return { verdict = verdict, own = own, proved = proved, leaves = leaves, elsewhere = elsewhere, mail_name = mail_name, beside_us = beside_us, trusted = trusted,
    split = split, from_domain = from_domain, most_from = MOST_FROM, most_head = MOST_HEAD }
end
