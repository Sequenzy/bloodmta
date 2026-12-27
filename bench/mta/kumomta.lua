-- KumoMTA set up to do the same work as BloodMTA in load.py. Its settings come from the environment.
local kumo = require 'kumo'

local dir = os.getenv 'BENCH_DIR'
local sign = os.getenv 'BENCH_DKIM' == '1'
-- `flush = true` on a RocksDB spool only picks fsync over fdatasync. It does not make a message wait
-- for either: this does.
local sync = os.getenv 'BENCH_SYNC' == '1'
local hold = os.getenv 'BENCH_HOLD' == '1'

kumo.on('pre_init', function()
  if sync then
    -- Each sync blocks a thread. With the default number of threads this is two to five times
    -- slower, and with many more than 32 it gets worse again on 8 cores.
    kumo.set_smtpsrv_threads(32)
  end
  if sign then
    -- As KumoMTA's documentation suggests.
    kumo.dkim.set_signing_threads(math.ceil(kumo.available_parallelism() / 2))
  end
end)

kumo.on('init', function()
  kumo.configure_accounting_db_path(dir .. '/accounting.db')
  for _, name in ipairs { 'data', 'meta' } do
    kumo.define_spool {
      name = name,
      path = dir .. '/' .. name,
      kind = 'RocksDB',
      -- The laptop's disk is nearly full.
      min_free_space = '1%',
      min_free_inodes = 0,
      rocks_params = {
        increase_parallelism = kumo.available_parallelism(),
      },
    }
  end
  kumo.configure_local_logs {
    log_dir = dir .. '/logs',
    min_free_space = '1%',
    min_free_inodes = 0,
  }
  kumo.start_esmtp_listener {
    listen = '127.0.0.1:' .. os.getenv 'BENCH_IN',
    hostname = 'mx.test',
    relay_hosts = { '127.0.0.1' },
  }
end)

kumo.on('get_queue_config', function(domain, tenant, campaign, routing_domain)
  return kumo.make_queue_config {
    protocol = { smtp = { mx_list = { '127.0.0.1' } } },
  }
end)

kumo.on('get_egress_path_config', function(routing_domain, source, site)
  return kumo.make_egress_path {
    smtp_port = tonumber(os.getenv 'BENCH_OUT'),
    connection_limit = tonumber(os.getenv 'BENCH_CONNECTIONS'),
    prohibited_hosts = {},
    enable_tls = 'Disabled',
    enable_mta_sts = false,
    enable_dane = false,
    -- With the default of 1024 a burst is put off by up to a minute. When mail is held, that is
    -- what should happen.
    max_ready = hold and 1024 or 200000,
  }
end)

kumo.on('smtp_server_message_received', function(msg)
  if sync then
    msg:set_force_sync(true)
  end
  if sign then
    msg:dkim_sign(kumo.dkim.rsa_sha256_signer {
      domain = 'example.org',
      selector = 's',
      headers = { 'From', 'To', 'Subject' },
      key = dir .. '/key',
    })
  end
end)
