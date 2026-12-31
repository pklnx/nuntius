-- Nuntius, filter role: what the filter remembers from one mail to the next, in filter-valkey
-- (pklnx/nuntius#165). spam.lua loads this file and asks it. rspamd's Bayes keeps its words in
-- the same place by itself (rspamd.conf).
--
--   RS_<number>          a group of words: how often in spam, how often in normal mail
--   RS                   how many mails of each kind were learned
--   learned_ids          hashes of the learned mails, so that none counts twice
--   nuntius_learned_*    how many were learned on each day
--   nuntius_delay_<hash> a doubtful mail that was put off, for a day
--   nuntius_sent_<hash>  how many mails of a mailbox have taught, for a day
--
-- Nothing here is needed for a mail. Without Valkey there is no delay and nothing is learned:
-- the mail goes on with all other checks, and the log has an error.
--
-- Everything that was learned is gone at most `keep_days` after it was learned for the FIRST
-- time: learning it again does not move the end. rspamd sets no end by itself, and its module
-- bayes_expiry keeps the words that say the most for ever. So the function age() below does it,
-- in the worker that nuntius-teach talks to, of which there is one.
local log = require 'rspamd_logger'
local util = require 'rspamd_util'
local hash = require 'rspamd_cryptobox_hash'
local lua_redis = require 'lua_redis'

local cfg = rspamd_config:get_all_opt('nuntius')
local DAY = 86400
local redis = lua_redis.parse_redis_server('nuntius') or error('rspamd.conf has no section redis')

-- What the operator taught stays. rspamd takes a mail that it learned as the other kind for a
-- correction, also when a user sends it. So for a mail that teaches by itself every learned
-- mail counts as learned in the same way, and rspamd leaves it out.
local bayes = require 'lua_bayes_redis'
local init_cache = bayes.lua_bayes_init_cache
bayes.lua_bayes_init_cache = function(...)
  local check, remember = init_cache(...)
  return check and function(task, id, done)
    check(task, id, function(t, found, kind) done(t, found, found and task:cache_get('nuntius_teach') or kind) end)
  end, remember
end

-- A name for something that must not be readable in Valkey.
local function hidden(prefix, ...)
  local h = hash.create()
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
-- with a stolen password can shape the filter.
local TEACH = lua_redis.add_redis_script([[
  local normal, spam = tonumber(redis.call('HGET', 'RS', 'learns_ham') or 0), tonumber(redis.call('HGET', 'RS', 'learns_spam') or 0)
  if normal >= 2 * spam + tonumber(ARGV[2]) then return 'enough' end
  local number = redis.call('INCR', KEYS[1])
  if number == 1 then redis.call('EXPIRE', KEYS[1], ARGV[3]) end
  return number > tonumber(ARGV[1]) and 'limit' or 'yes'
]], redis)

local function teach(task, mailbox, done)
  local key = hidden('nuntius_sent_', mailbox:lower())
  lua_redis.exec_redis_script(TEACH, { task = task, is_write = true, key = key }, function(err, answer)
    if err then log.errx(task, 'nuntius: no answer of Valkey, so the mail teaches nothing: %s', err) end
    done(not err and answer == 'yes')
  end, { key }, { tostring(cfg.mailbox_a_day), tostring(cfg.more_normal), tostring(DAY) })
end

-- One step: some words get their end, and what was learned `keep_days` ago leaves the counts,
-- so that the filter is not sure of itself with the few words of the last weeks. How many
-- were learned today is what the counts have more than the days before. Returns where the next
-- step begins.
local AGE = lua_redis.add_redis_script([[
  local found = redis.call('SCAN', KEYS[1], 'MATCH', 'RS_*', 'COUNT', ARGV[3])
  for _, key in ipairs(found[2]) do redis.call('EXPIRE', key, ARGV[2], 'NX') end
  for i = 0, 5 do redis.call('EXPIRE', 'learned_ids' .. ('X'):rep(i), ARGV[2], 'NX') end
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
  local function age()
    lua_redis.exec_redis_script(AGE, { ev_base = ev_base, is_write = true }, function(err, next_place)
      if err then return log.errx(rspamd_config, 'nuntius: no answer of Valkey, so learned words get no end now: %s', err) end
      place = tostring(next_place)
    end, { place }, { tostring(math.floor(util.get_time() / DAY)), tostring((cfg.keep_days - 1) * DAY), tostring(cfg.age_step), tostring(cfg.keep_days - 1) })
    return true
  end
  -- A round through the most that fits into Valkey takes less than a day. Hence the day less.
  rspamd_config:add_periodic(ev_base, cfg.age_every, age, true)
end)

return { delay = delay, teach = teach }
