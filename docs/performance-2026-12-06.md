# TARA performance measurements

Measured 2026-12-06T20:53:48Z on Windows-11-10.0.26200-SP0 (AMD64), Python 3.12.6.
In-process engine, temporary state, no AI risk agent, no network. Reproduce with `python tools/bench.py`.

| Operation | Samples | Median | p95 | Max |
|---|---|---|---|---|
| authorize: allowed action | 500 | 1.67 ms | 2.621 ms | 4.792 ms |
| authorize: action needing approval | 300 | 1.794 ms | 2.541 ms | 3.481 ms |
| consume: execution-bound grant | 300 | 2.271 ms | 2.966 ms | 3.803 ms |
| full approval round trip (machine time only) | 200 | 8.307 ms | 11.5 ms | 17.276 ms |
| MCP tool call, direct to server | 200 | 0.505 ms | 0.739 ms | 74.732 ms |
| MCP tool call, through TARA gateway | 200 | 3.815 ms | 5.601 ms | 57.248 ms |

- **Gateway overhead:** 3.31 ms added per MCP tool call (median).
- **Concurrent authorize:** 2000 requests from 8 threads in 3.552 s (563.0 per second; every limit check and record is serialized for correctness).
- **Audit verification:** 2301 signed entries verified in 0.387 s (5943.0 per second), result OK.
- The approval round trip excludes human time (reading and entering the code), which dominates in practice.

