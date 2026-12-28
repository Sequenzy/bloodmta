# Idle MX routes

The scheduler keeps queue IDs, site IDs, provider groups, rates and failure
history for the life of an engine. The engine also keeps the source and site
labels used by queue inspection, holds and late SMTP results. An idle site can
release its separate host and address arrays while retaining these records.

Each `Engine.tidy` outside a sync visits at most 4,096 queues and sites
combined. A pass records the initial queue and route counts, then checks
queues before releasing any targets. A live binding, ready mail, a retry or
a hold protects the shared site. New DNS answers protect refreshed entries
through the rest of the pass. Pending dials and open connections are checked
again when the site is visited.

Expiry follows the scheduler clock. The next ready message on an expired,
idle queue goes through DNS before a connection can use that site again.
Maintenance leaves queue bindings unchanged.

For a snapshot of Q queues and S sites, a pass takes up to
`ceil((Q + S) / 4096)` eligible calls. At the usual ten-second interval,
large installations can take many minutes to finish a pass. Traffic during
a pass can defer cleanup until the next one. This bounds maintenance work
per call. Total memory still depends on queue and site cardinality, including
the site strings and one boolean per route, and on the number of active routes.

The in-memory fixture in `pkg/mta/route_retention_tests.blood` creates
2,304 sites with ten hosts and eight addresses per host. After expiry the
first call leaves 5,120 hosts and 40,960 addresses. The second leaves zero
hosts, zero host vector capacity and zero addresses. These counts measure
retained data structures. The allocator can keep released memory for reuse.
