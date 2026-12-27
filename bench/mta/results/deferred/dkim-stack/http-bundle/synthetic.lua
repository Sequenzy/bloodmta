-- Isolated loopback fixture. The generator delivers static MIME, one recipient per job.
local kumo = require 'kumo'
local root = assert(os.getenv('TRIAL_DIR'))
local keys = tonumber(os.getenv('TRIAL_KEYS'))
assert(keys == 1 or keys == 2)

kumo.on('init', function()
  kumo.configure_accounting_db_path(root .. '/accounting.db')
  kumo.start_http_listener {
    listen = '127.0.0.1:' .. os.getenv('TRIAL_HTTP'),
    trusted_hosts = { '127.0.0.1' },
    request_body_limit = 1048576,
  }
  for _, name in ipairs({ 'data', 'meta' }) do
    kumo.define_spool {
      name = name,
      kind = 'LocalDisk',
      path = root .. '/' .. name,
      min_free_space = '1%',
      min_free_inodes = 0,
    }
  end
  kumo.configure_local_logs {
    log_dir = root .. '/logs',
    min_free_space = '1%',
    min_free_inodes = 0,
    per_record = { Delayed = { enable = false } },
  }
end)

kumo.on('get_queue_config', function()
  return kumo.make_queue_config {
    protocol = { smtp = { mx_list = { '127.0.0.1' } } },
  }
end)

kumo.on('get_egress_path_config', function()
  return kumo.make_egress_path {
    smtp_port = tonumber(os.getenv('TRIAL_SMTP')),
    connection_limit = 50,
    prohibited_hosts = {},
    enable_tls = 'Disabled',
    enable_mta_sts = false,
    enable_dane = false,
  }
end)

local fields = {
  'From', 'To', 'Cc', 'Subject', 'Date', 'Message-ID', 'Reply-To',
  'In-Reply-To', 'References', 'MIME-Version', 'Content-Type',
  'Content-Transfer-Encoding', 'List-Unsubscribe', 'List-Unsubscribe-Post',
  'List-Id', 'Feedback-ID',
}

local function sign(msg, file, selector, domain)
  msg:dkim_sign(kumo.dkim.rsa_sha256_signer {
    domain = domain,
    selector = selector,
    headers = fields,
    key = root .. '/' .. file,
  })
end

kumo.on('http_message_generated', function(msg)
  sign(msg, 'key0', 's', 'example.org')
  if keys == 2 then
    sign(msg, 'key1', 'p', 'platform.test')
  end
end)
