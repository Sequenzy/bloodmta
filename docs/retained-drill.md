# Crash and replay drill for retained events

Run the [standalone regression](../tests/retained_crash.py) from a source
checkout with a built BloodMTA binary, Python 3, OpenSSL and a writable
`~/.cache` directory. Keep assertions enabled.

```sh
python3 -B tests/retained_crash.py .blood/bloodmta
```

The drill starts one relay at a time with a private temporary spool,
disposable credentials and two generated RSA-2048 keys. All HTTP and
SMTP sockets use IPv4 loopback. The relay has one literal smart host
and no trusted SMTP submission clients. The test discards relay stdout
throughout and removes its temporary files on exit.

## Expected results per layout

The drill runs the same sequence on the v8 append journal and the v9
reserved journal. Each layout starts from an empty spool.

1. Withhold the SMTP greeting, confirm three distinct HTTP 201 responses
   and kill the relay with SIGKILL. Run `export-events` twice while the
   relay is offline. Both exports must contain the same three acceptances,
   each bound to its original receipt ID and envelope.
2. Restart and keep the peer blocked. Query each original key and replay
   its identical bytes. Each replay must return 200 and the original
   receipt. A changed body under the same key must return 409. Each
   recipient must still be queued with zero prior deferrals.
3. Release SMTP. After the first three recipients leave the queue, submit
   a fourth message. For this message only, the peer stores the first
   DATA body and closes the socket before returning the final 250.
4. After the queue drains, kill the relay again. The offline export must
   retain the original prefix and contain exactly ten events. Reopen
   the drained spool, repeat lookup and replay for all four receipts,
   shut down cleanly and verify that the export is byte-identical.
   Check the envelope, original content and both signatures on every
   captured copy.
5. The [signed notification tools](notifications.md) synchronize the
   acceptance prefix and then the full export. At each step a second sync
   must append zero bytes. After the final sync the notifier must deliver
   all ten events in one batch and restart with nothing pending. The
   receiver database must reproduce every exported event in order.

| Recipient | SMTP behavior | Retained events in order | Copies stored |
| --- | --- | --- | ---: |
| `direct` | Success | accepted, delivered | 1 |
| `later` | 451 at RCPT, then success | accepted, deferred, delivered | 1 |
| `gone` | 550 at RCPT | accepted, bounced | 0 |
| `uncertain` | Lost DATA reply, then success | accepted, deferred, delivered | 2 |

A permanent refusal of this retained HTTP submission produces a local
bounce event and no additional delivery status notification. See
[retained event semantics](event-atomicity.md) for the separate behavior
of mail submitted over SMTP.

**One durable receipt can still lead to two remote copies.** The final
case demonstrates why a sender cannot infer whether a remote peer stored
a message when its final response disappears. The test triggers this
retry before replaying that key over HTTP. Matching HTTP replays must
leave the queue and event history unchanged.

This is a process-crash test. It does not simulate loss of device power,
a torn write or restoration of a stale spool. It exercises a small finite
batch and does not measure throughput or lifetime storage growth.
