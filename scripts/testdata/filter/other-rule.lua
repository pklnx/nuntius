-- scripts/filter-test.sh adds this to scan.lua: another rule that wants another result.
-- The mail names it: X-Want: <when>/<what>/<priority>.
local function want(task, now)
  local when, what, priority = (task:get_header('X-Want') or ''):match('^(%w+)/([%w ]+)/(%d+)$')
  if when ~= now then return end
  priority = tonumber(priority)
  if what == 'score' then task:insert_result('WANT_SCORE', 1.0)
  elseif what == 'skip' then task:set_flag('skip')
  elseif what == 'switch off' then
    task:disable_symbol('NUNTIUS_SCAN')
    task:disable_symbol('NUNTIUS_POINTS')
    task:disable_symbol('NUNTIUS_VERDICT')
  elseif what == 'least' or what == 'process all' then
    task:set_pre_result('no action', 'other', 'want', 0, priority, (what:gsub(' ', '_')))
  else
    task:set_pre_result(what, 'other', 'want', 0, priority)
  end
end
for _, now in ipairs { 'prefilter', 'normal', 'postfilter', 'idempotent' } do
  rspamd_config:register_symbol({
    name = 'WANT_' .. now:upper(), type = now, priority = 10, flags = 'empty,nostat,ignore_passthrough',
    callback = function(task) want(task, now) end,
  })
end
rspamd_config:register_symbol({ name = 'WANT_SCORE', type = 'virtual', score = 100.0, parent = 0 })
rspamd_config:set_metric_symbol({ name = 'WANT_SCORE', score = 100.0, group = 'want' })
