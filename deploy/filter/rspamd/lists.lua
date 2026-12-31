-- Nuntius, filter role: block lists of others (pklnx/nuntius#165). spam.lua loads this file and
-- adds what it finds to the points.
--
-- None is on unless the operator names it in FILTER_BLOCKLISTS (.env). Then the filter asks, for
-- mail from outside only:
--   * about the address that the mail comes from, unless it is one of a trusted sender,
--   * about the domain of each link that is not one of ours, without the rest of the link, and of
--     each good DKIM signature. What a link is stands at links_of().
-- A question goes out as a name in the DNS below the list's own zone, through filter-unbound. No
-- address of a sender or a recipient and no text is in it.
--
-- A list is a help and never a condition. Without an answer its points are missing, and the mail
-- goes on. So nothing here delays or refuses a mail by itself, not even an error in this file while
-- a mail is checked:
--   * Of each zone one name is asked first, the others only after an answer. So a zone that is
--     silent costs a mail one wait, at most the time of one question (dns, rspamd.conf), and one that
--     falls silent after its first answer two.
--   * After two questions in a row without an answer nobody asks this zone for `list_pause`.
--   * A list that says that we may not ask is left alone for `list_refused`.
-- Nobody asks a list only to see whether it works: what is known about it comes from real mails.
--
-- What the numbers in the answers mean is from the configuration that rspamd 4.3.3 brings, and for
-- spamhaus and surbl also from the pages of their providers (2026-12-31).
local log = require 'rspamd_logger'
local util = require 'rspamd_util'

local cfg = rspamd_config:get_all_opt('nuntius')

-- By the last two numbers of an answer 127.0.x.y: the name of a finding in points.lua.
local function each(finding, ...)
  local all = {}
  for _, number in ipairs({ ... }) do all[number] = finding end
  return function(number) return all[number] end
end
local function either(a, b) return function(number) return a(number) or b(number) end end

local KNOWN = {
  spamhaus = {
    { zone = 'zen.spamhaus.org', asks = 'address',
      finds = either(each('listed_address', '0.2', '0.3', '0.4', '0.5', '0.6', '0.7', '0.9'), each('listed_dial_up', '0.10', '0.11')) },
    -- The second group are domains of others in which somebody has put something bad.
    { zone = 'dbl.spamhaus.org', asks = 'domains', signed = true,
      finds = either(each('listed_domain', '1.2', '1.4', '1.5', '1.6'), each('abused_domain', '1.102', '1.103', '1.104', '1.105', '1.106')) },
  },
  surbl = {
    -- A sum: 8 (phishing), 16 (malware) and 64 (abuse) are lists of bad domains, 128 is one of domains
    -- of others. 4 (disposable mail) and 32 (click tracker) are no sign of spam: newsletters have those too.
    { zone = 'multi.surbl.org', asks = 'domains', refuses = '0.1',
      finds = function(number)
        local sum = tonumber(number:match('^0%.(%d+)$') or 0)
        local function has(bit) return math.floor(sum / bit) % 2 == 1 end
        return (has(8) or has(16) or has(64)) and 'listed_domain' or has(128) and 'abused_domain' or nil
      end },
  },
  mailspike = {
    { zone = 'rep.mailspike.net', asks = 'address', finds = each('listed_address', '0.10', '0.11', '0.12') },
  },
}

local on, zones = {}, {}
for name in (cfg.blocklists or ''):gmatch('%S+') do
  if not KNOWN[name] then
    error('FILTER_BLOCKLISTS in .env: there is no block list "' .. name .. '". There are: spamhaus, surbl, mailspike', 0)
  end
  if not on[name] then
    on[name] = true
    table.insert(on, name)
    for _, zone in ipairs(KNOWN[name]) do
      zone.list, zone.fails, zone.quiet = name, 0, 0
      table.insert(zones, zone)
    end
  end
end
table.sort(on)

-- How it goes with each list, for `nuntius status`: ok, refused, or silent if no question had an
-- answer and the last one was at least `list_silent` after the first. One lost answer and then no
-- mail for hours says nothing about a list.
local function states()
  local all = {}
  for i, name in ipairs(on) do
    local state = 'ok'
    for _, zone in ipairs(KNOWN[name]) do
      if zone.refused then
        state = 'refused'
      elseif zone.silent and zone.lost - zone.silent >= cfg.list_silent and state == 'ok' then
        state = 'silent'
      end
    end
    all[i] = { name = name, state = state }
  end
  return all
end

-- An error here must not hold up a mail: it only takes the points away.
local function safely(task, fn)
  return function(...)
    local ok, err = pcall(fn, ...)
    if not ok then log.errx(task, 'nuntius: error in lists.lua, so points are missing: %s', err) end
  end
end

local NO_ANSWER = { ['requested record is not found'] = true, ['no records with this name'] = true }

-- Asks a zone about one name. Calls more() if it has answered and may be asked again. Returns whether
-- the question went out.
local function ask(task, zone, name, find, more)
  return task:get_resolver():resolve_a({
    task = task, name = name .. '.' .. zone.zone, forced = true,
    callback = safely(task, function(_, _, results, err)
      local now = util.get_time()
      if (type(results) ~= 'table' or #results == 0) and err and not NO_ANSWER[err] then
        zone.silent, zone.lost, zone.fails = zone.silent or now, now, zone.fails + 1
        if zone.fails >= 2 then
          if now >= zone.quiet then log.warnx(rspamd_config, 'nuntius: no answer from the block list %s (%s): its points are missing', zone.list, zone.zone) end
          zone.quiet = now + cfg.list_pause
        end
        return
      end
      local refused = false
      for _, address in ipairs(type(results) == 'table' and results or {}) do
        local net, number = tostring(address):match('^127%.(%d+)%.(%d+%.%d+)$')
        if net == '255' or net == '0' and number == zone.refuses then
          refused = true
        elseif net == '0' then
          local finding = zone.finds(number)
          if finding then find(finding) end
        end
      end
      zone.silent, zone.fails = nil, 0
      if refused then
        if now >= zone.quiet then log.warnx(rspamd_config, 'nuntius: the block list %s (%s) refuses our questions: its points are missing', zone.list, zone.zone) end
        zone.refused, zone.quiet = true, now + cfg.list_refused
        return
      end
      zone.refused = nil
      if more then more() end
    end),
  })
end

-- The name for an address: its parts from the last to the first.
local function reversed(ip) return table.concat(ip:inversed_str_octets(), '.') end

-- Calls use() with each link that a reader can follow: in the text those that begin with http://,
-- https:// or www., and in HTML the target of each link by the same rule. use() returns true for "no
-- more". rspamd finds more, and that says something about the text of a mail: names in the
-- subject, targets inside another link (flag "query"), and each word with a dot that ends like a domain
-- (flag "schemaless"), such as the name of a file. What HTML shows for a link has no flag "text".
local function links_of(task, use)
  local function is_link(link, flags)
    local protocol = link:get_protocol()
    return (protocol == 'http' or protocol == 'https') and not flags.numeric and not flags.no_tld
      and (not flags.schemaless or (link:get_host() or ''):lower():sub(1, 4) == 'www.')
  end
  -- The targets on their own: rspamd keeps an address that is there twice once, with the flags of the
  -- first place.
  local enough = false
  for _, part in ipairs(task:get_text_parts() or {}) do
    local html = not enough and part:is_html() and part:get_html()
    if html then
      html:foreach_tag({ 'a', 'area' }, function(tag)
        local link = tag:get_extra()
        if type(link) == 'userdata' and link.get_flags and is_link(link, link:get_flags()) then enough = use(link) end
        return enough
      end)
    end
  end
  for _, link in ipairs(not enough and task:get_urls() or {}) do
    local flags = link:get_flags()
    if flags.text and not flags.query and is_link(link, flags) and use(link) then return end
  end
end

-- Names that DNS does not allow are left out: a part has at most 63 letters, a whole question 253.
local function allowed(name)
  for part in name:gmatch('[^.]+') do
    if #part > 63 then return false end
  end
  for _, zone in ipairs(zones) do
    if #name + 1 + #zone.zone > 253 then return false end
  end
  return true
end

-- The domains to ask about: those that somebody has registered, without ours and without names
-- that only a network of its own knows. in_dns gives a name as in the DNS. Two lists: of the links,
-- and all, with those of the good signatures.
local function domains(task, sender, in_dns)
  local links, all, seen = {}, {}, {}
  local function add(name, linked)
    name = name and in_dns(task, name)
    if not name or not allowed(name) or not name:find('.', 1, true) or sender.own(name) or sender.beside_us(name) then return end
    if not seen[name] and #all < cfg.most_domains then table.insert(all, name) end
    if linked and seen[name] ~= 'link' and #links < cfg.most_domains then table.insert(links, name) end
    seen[name] = linked and 'link' or seen[name] or 'signature'
  end
  for _, r in ipairs(task:get_dkim_results() or {}) do
    if r.result == 'allow' then add(util.get_tld(r.domain or '')) end
  end
  links_of(task, function(link)
    add(link:get_tld(), true)
    return #links >= cfg.most_domains
  end)
  return links, all
end

-- tools: in_dns and is_public of spam.lua. Returns what was found so far (a set) for a mail, and
-- the states of all lists. Without a list there is no symbol, and nobody is asked.
return function(sender, tools)
  local FOUND = 'nuntius_lists'
  if #zones > 0 then
    rspamd_config:register_symbol({
      name = 'NUNTIUS_LISTS', type = 'normal', score = 0.0, flags = 'empty,nostat,ignore_passthrough',
      callback = function(task)
        local found = {}
        task:cache_set(FOUND, found)
        safely(task, function()
          local ip = task:get_from_ip()
          -- As everywhere: nobody is asked about mail with a login or the gate's proof.
          if task:get_user() or not ip or not ip:is_valid() then return end
          local links, all = domains(task, sender, tools.in_dns)
          for _, zone in ipairs(zones) do
            local names = zone.signed and all or links
            if zone.asks == 'address' then names = { tools.is_public(ip) and not next(sender.trusted(ip)) and reversed(ip) or nil } end
            local function find(finding)
              if not found[finding] then log.infox(task, 'nuntius: %s: %s', zone.list, finding) end
              found[finding] = true
            end
            if names[1] and util.get_time() >= zone.quiet then
              -- The first is the first that goes out.
              for first = 1, #names do
                if ask(task, zone, names[first], find, function()
                  for i = first + 1, #names do ask(task, zone, names[i], find) end
                end) then break end
              end
            end
          end
        end)()
      end,
    })
    -- Only then it is known which signatures are good.
    rspamd_config:register_dependency('NUNTIUS_LISTS', 'DKIM_CHECK')
    log.infox(rspamd_config, 'nuntius: block lists: %s', table.concat(on, ', '))
  end
  return { found = function(task) return task:cache_get(FOUND) or {} end, states = states }
end
