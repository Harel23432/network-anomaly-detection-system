This project detects abnormal network traffic patterns by monitoring per-IP packet rates over time, demonstrating how concurrent systems can analyze streaming data for potential misuse or denial-of-service behavior.
I used a producer–consumer architecture to decouple packet generation from analysis, reflecting how real network monitoring systems ingest and process traffic concurrently.
Sliding time windows track sustained traffic bursts rather than short spikes. Thread-safe queues, mutexes, and atomics ensure safe coordination between simulators and workers while supporting clean shutdowns.
The traffic generator is embedded to make the system self-contained and testable without external dependencies.
Running the executable starts multiple traffic simulator threads and worker threads. The system runs for a fixed duration, generating synthetic packets and printing alerts when traffic from a single IP exceeds the configured threshold.
After the simulation window ends, all threads shut down cleanly.
I chose clarity and correctness over maximum throughput. Packet processing uses mutex-protected data structures and O(N) window scans for simplicity. This approach is easier to reason about but would not scale to high-throughput production systems without optimization.
The goal was to demonstrate concurrency patterns and anomaly logic, not to build a lock-free IDS.
