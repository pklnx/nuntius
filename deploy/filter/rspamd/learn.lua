-- Nuntius, filter role: what the filter remembers from one mail to the next, in filter-valkey
-- (pklnx/nuntius#165). spam.lua loads this file and asks it. rspamd's Bayes keeps its words in
-- the same place by itself (rspamd.conf).
--
--   RS_<number>          a group of words: how often in spam, how often in normal mail
--   RS                   how many mails of each kind were learned
--   learned_ids          hashes of the learned mails, so that none counts twice
--   nuntius_learned_*    how many were learned on each day
--   nuntius_delay_<hash> a doubtful mail that was put off, for a day
--   nuntius_sent_<hash>  how many mails of a mailbox were used for learning, for a day
--
-- Nothing here is needed for a mail. Without Valkey there is no delay and nothing is learned:
-- the mail goes on with all other checks, and the log has an error.
--
-- Everything that was learned is gone at most `keep_days` after it was learned for the FIRST
-- time: learning it again does not move the end. rspamd sets no end by itself, and its module
-- bayes_expiry keeps the words that say the most for ever. So the words get their end here, right
-- after they were learned. The function age() below does it once more for all of them, should
-- that have failed, in the worker that nuntius-teach talks to, of which there is one.
local log = require 'rspamd_logger'
local util = require 'rspamd_util'
local hash = require 'rspamd_cryptobox_hash'
local ucl = require 'ucl'
local lua_redis = require 'lua_redis'

local cfg = rspamd_config:get_all_opt('nuntius')
local DAY = 86400
local END = tostring((cfg.keep_days - 1) * DAY)
local redis = lua_redis.parse_redis_server('nuntius') or error('rspamd.conf has no section redis')

-- What the operator taught stays. rspamd takes a mail that it learned as the other kind for a
-- correction, also when a user sends it. So for a mail that teaches by itself every learned
-- mail counts as learned in the same way, and rspamd leaves it out.
local bayes = require 'lua_bayes_redis'
local init_cache, init_words = assert(bayes.lua_bayes_init_cache), assert(bayes.lua_bayes_init_statfile)
bayes.lua_bayes_init_cache = function(...)
  local check, remember = init_cache(...)
  return check and function(task, id, done)
    check(task, id, function(t, found, kind) done(t, found, found and task:cache_get('nuntius_teach') or kind) end)
  end, remember
end

-- Only groups of words of the subject and of the text are kept. rspamd would also learn the name
-- of the sender, names of files, domains of links, some headers, the time and the text of attached
-- files. get_stat_tokens says for each number where it comes from, in the order of the numbers.
--
-- Text of the mail itself is plain or HTML, has no file name, and has nothing but multiparts around
-- it. What hangs below any other part belongs to an attached mail or file. The parts of a
-- multipart/digest are mails, whatever they say.
local function is_text(part)
  local mime = part:get_mimepart()
  local kind, name = mime:get_type()
  if kind ~= 'text' or name ~= 'plain' and name ~= 'html' then return false end
  while mime do
    if mime:is_attachment() or mime:get_filename() then return false end
    mime = mime:get_parent()
    if mime and (not mime:is_multipart() or select(2, mime:get_type()) == 'digest') then return false end
  end
  return true
end

-- Notes which of the first `last` words follow each other; rspamd leaves out words such as "and".
-- So no group comes in from elsewhere only because the mail itself has both words too.
local function follow(found, words, last)
  local before
  for i = 1, math.min(#words, last or #words) do
    local left_out = false
    for _, flag in ipairs(words[i][4]) do left_out = left_out or flag == 'stop_word' or flag == 'skipped' end
    if not left_out then
      local word = tostring(words[i][1])
      if before then found[word .. '\0' .. before] = true end
      before = word
    end
  end
end

local function kept(task, numbers)
  local text, subject = {}, {}
  for _, part in ipairs(task:get_text_parts() or {}) do
    if is_text(part) then follow(text, part:get_words('full') or {}) end
  end
  -- rspamd puts the name of the sender behind the subject.
  follow(subject, task:get_meta_words('full') or {}, #(util.tokenize_text(task:get_subject() or '') or {}))
  local list, seen = {}, {}
  for i, token in ipairs(task:get_stat_tokens() or {}) do
    local flags, from = token.flags or {}, text
    if flags.header then from = subject end
    local number = numbers[i]
    if flags.text and not flags.lua and not flags.meta and not flags.exception
      and from[tostring(token.t1) .. '\0' .. tostring(token.t2)] and number == 'RS_' .. token.data and not seen[number] then
      seen[number], list[#list + 1] = true, number
      -- So that one mail cannot fill the memory of the filter.
      if #list == cfg.groups_a_mail then break end
    end
  end
  return list
end

local AT_ONCE = lua_redis.add_redis_script([[
  for _, key in ipairs(cmsgpack.unpack(ARGV[1])) do redis.call('EXPIRE', key, ARGV[2], 'LT') end
]], redis)

bayes.lua_bayes_init_statfile = function(...)
  local classify, learn = init_words(...)
  return classify, learn and function(task, key, id, class, symbol, forget, numbers, done)
    -- A number has at most 24 bytes. Reading a much longer list needs memory that mail needs.
    if numbers:len() > cfg.groups_a_mail * 240 then return done(task, false, 'too much text') end
    local parser = ucl.parser()
    local ok, err = parser:parse_text(numbers, 'msgpack')
    if not ok then return done(task, false, err) end
    local list = kept(task, parser:get_object())
    -- rspamd says the same, but it counts what was left out here too.
    if #list == 0 then return done(task, false, 'less tokens than needed') end
    list = ucl.to_format(list, 'msgpack')
    learn(task, key, id, class, symbol, forget, list, function(t, learned, why)
      if not learned then return done(t, learned, why) end
      lua_redis.exec_redis_script(AT_ONCE, { task = task, is_write = true, key = key }, function(failed)
        if failed then log.errx(task, 'nuntius: no answer of Valkey, so learned words get their end later: %s', failed) end
        done(t, learned, why)
      end, {}, { list, END })
    end)
  end
end

-- A name for something that must not be readable in Valkey. The key is new at each start and is
-- stored nowhere, so nobody who has the data can look up an address. A restart so forgets which
-- mail waited (it waits once more), and starts the count of each mailbox again.
local KEY = util.random_hex(32)
local function hidden(prefix, ...)
  local h = hash.create()
  h:update(KEY)
  for _, text in ipairs({ ... }) do h:update(#text .. ':' .. text) end
  return prefix .. h:hex():sub(1, 32)
end

-- Calls done with true if a mail must wait: this sender, these recipients and this server were
-- not here before, or less than `delay` ago. SET answers with the time that was there.
local function delay(task, sender, recipients, from, done)
  local all = {}
  for _, r in ipairs(recipients) do all[#all + 1] = r:lower() end
  table.sort(all)
  local now, key = math.floor(util.get_time()), hidden('nuntius_delay_', sender:lower(), table.concat(all, ','), from)
  local function answer(err, before)
    if err then
      log.errx(task, 'nuntius: no answer of Valkey, so the mail is not put off: %s', err)
      return done(false)
    end
    before = type(before) == 'string' and tonumber(before)
    done(not before or now - before < cfg.delay)
  end
  if not lua_redis.redis_make_request(task, redis, key, true, answer, 'SET', { key, tostring(now), 'NX', 'GET', 'EX', tostring(DAY) }) then
    answer('no connection')
  end
end

-- Whether one more mail of a mailbox may teach "normal". Both limits are there so that nobody
-- with a stolen password can shape the filter. Above `most_entries` only the operator teaches: so
-- what was taught by hand always has room, and nothing of it has to go for the mail of users.
local TEACH = lua_redis.add_redis_script([[
  local normal, spam = tonumber(redis.call('HGET', 'RS', 'learns_ham') or 0), tonumber(redis.call('HGET', 'RS', 'learns_spam') or 0)
  if normal >= 2 * spam + tonumber(ARGV[2]) then return 'enough' end
  if redis.call('DBSIZE') >= tonumber(ARGV[4]) then return 'full' end
  if tonumber(redis.call('GET', KEYS[1]) or 0) >= tonumber(ARGV[1]) then return 'limit' end
  if redis.call('INCR', KEYS[1]) == 1 then redis.call('EXPIRE', KEYS[1], ARGV[3]) end
  return 'yes'
]], redis)

local function teach(task, mailbox, done)
  local key = hidden('nuntius_sent_', mailbox:lower())
  lua_redis.exec_redis_script(TEACH, { task = task, is_write = true, key = key }, function(err, answer)
    if err then log.errx(task, 'nuntius: no answer of Valkey, so the mail teaches nothing: %s', err) end
    done(not err and answer == 'yes')
  end, { key }, { tostring(cfg.mailbox_a_day), tostring(cfg.more_normal), tostring(DAY), tostring(cfg.most_entries) })
end

-- One step: some words get their end, and what was learned `keep_days` ago leaves the counts,
-- so that the filter is not sure of itself with the few words of the last weeks. How many
-- were learned today is what the counts have more than the days before. Returns where the next
-- step begins.
local AGE = lua_redis.add_redis_script([[
  local found = redis.call('SCAN', KEYS[1], 'MATCH', 'RS_*', 'COUNT', ARGV[3])
  for _, key in ipairs(found[2]) do redis.call('EXPIRE', key, ARGV[2], 'LT') end
  for i = 0, 5 do redis.call('EXPIRE', 'learned_ids' .. ('X'):rep(i), ARGV[2], 'LT') end
  local today, last = tonumber(ARGV[1]), tonumber(ARGV[1]) - tonumber(ARGV[4])
  for _, name in ipairs({ 'learns_ham', 'learns_spam' }) do
    local count, days = tonumber(redis.call('HGET', 'RS', name) or 0), 'nuntius_' .. name:gsub('^learns', 'learned')
    local all, rest, gone = redis.call('HGETALL', days), count, 0
    for i = 1, #all, 2 do
      rest = rest - tonumber(all[i + 1])
      if tonumber(all[i]) <= last then
        gone = gone + tonumber(all[i + 1])
        redis.call('HDEL', days, all[i])
      end
    end
    if rest ~= 0 then redis.call('HINCRBY', days, today, rest) end
    if gone ~= 0 then redis.call('HSET', 'RS', name, math.max(0, count - gone)) end
  end
  return found[1]
]], redis)

rspamd_config:add_on_load(function(_, ev_base, worker)
  if not worker:is_primary_controller() then return end
  local place = '0'
  -- If Valkey is full and nothing in it has an end, it takes no script either, and nothing would
  -- ever change. EXPIRE alone it still takes: so some words get their end, and make room.
  local function some()
    lua_redis.redis_make_request_taskless(ev_base, rspamd_config, redis, nil, true, function(err, found)
      for _, key in ipairs(not err and found[2] or {}) do
        lua_redis.redis_make_request_taskless(ev_base, rspamd_config, redis, key, true, function() end, 'EXPIRE', { key, END, 'LT' })
      end
      place = err and place or tostring(found[1])
    end, 'SCAN', { place, 'MATCH', 'RS_*', 'COUNT', '200' })
  end
  local function age()
    lua_redis.exec_redis_script(AGE, { ev_base = ev_base, is_write = true }, function(err, next_place)
      if err then
        log.errx(rspamd_config, 'nuntius: no answer of Valkey, so learned words get no end now: %s', err)
        return some()
      end
      place = tostring(next_place)
    end, { place }, { tostring(math.floor(util.get_time() / DAY)), END, tostring(cfg.age_step), tostring(cfg.keep_days - 1) })
    return true
  end
  -- A round through the most that fits into Valkey takes less than a day. Hence the day less.
  rspamd_config:add_periodic(ev_base, cfg.age_every, age, true)
end)

return { delay = delay, teach = teach }
