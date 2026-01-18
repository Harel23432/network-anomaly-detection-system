#include <iostream>
#include <vector>
#include <unordered_map>
#include <chrono>
#include <thread>
#include <mutex>
#include <random>
#include <atomic>
#include <queue>
#include <condition_variable>
#include <cmath>
#include <algorithm>

using namespace std::chrono;

// ------------------------
// Packet Struct
// ------------------------
struct Packet { //The struct is simple, so copying is cheap
    std::string srcIP;
    std::string dstIP;
    uint16_t srcPort;
    uint16_t dstPort;
    size_t payloadSize;
    uint64_t timestamp; //The timestamp is critical for the anomaly detection logic
};

// ------------------------
// Thread-safe Queue for Packets
// ------------------------
//This is used to queue packets from the simulator to the workers.
//Provide a thread safe queue for inter thread communication.
template<typename T> 
class ThreadSafeQueue {
private:
    std::queue<T> queue_;
    std::mutex mtx_;
    std::condition_variable cv_;
public:
    void push(const T& value) {
        std::lock_guard<std::mutex> lock(mtx_);
        queue_.push(value);
        cv_.notify_one();
    }

    bool pop(T& value) {
        std::unique_lock<std::mutex> lock(mtx_);
        cv_.wait(lock, [this] { return !queue_.empty(); });
        value = queue_.front();
        queue_.pop();
        return true;
    }

    bool try_pop(T& value) {
        std::lock_guard<std::mutex> lock(mtx_);
        if (queue_.empty()) return false;
        value = queue_.front();
        queue_.pop();
        return true;
    }
};

// ------------------------
// Fixed-size sliding window buffer
// ------------------------
//Maintain a fixed-size sliding window of timestamps per IP.
//Efficiently keeps last 100 timestamps per IP, Avoids reallocations that a std::deque would do, and Could become slow for very large windows if you do frequent iterations.
template<size_t N>
class CircularBuffer {
private:
    std::vector<uint64_t> buffer_;
    size_t start_ = 0;
    size_t count_ = 0;
public:
    CircularBuffer() : buffer_(N, 0) {}
    void push(uint64_t value) {
        buffer_[(start_ + count_) % N] = value;
        if (count_ < N) count_++;
        else start_ = (start_ + 1) % N;
    }

    const std::vector<uint64_t>& getBuffer() const { return buffer_; }
    size_t size() const { return count_; }
    uint64_t operator[](size_t i) const { return buffer_[(start_ + i) % N]; }
};

// ------------------------
// Anomaly Detector
// ------------------------
//Detect anomalous traffic bursts from an IP.
//Iterating over timestamps for each packet is O(N), could be improved with a queue that pops old timestamps.
//Thread - safe because of std::mutex.
class AnomalyDetector {
private:
    struct IPStats {
        CircularBuffer<100> timestamps; // last 100 packets
    };

    std::unordered_map<std::string, IPStats> ipHistory_;
    std::mutex mtx_;
    uint64_t windowMs_;
    size_t pktThreshold_;

public:
    AnomalyDetector(uint64_t windowMs = 5000, size_t pktThreshold = 20)
        : windowMs_(windowMs), pktThreshold_(pktThreshold) {
    }

    void processPacket(const Packet& pkt) {
        std::lock_guard<std::mutex> lock(mtx_);
        auto& stats = ipHistory_[pkt.srcIP];
        stats.timestamps.push(pkt.timestamp);

        // Count packets in window
        size_t count = 0;
        for (size_t i = 0; i < stats.timestamps.size(); i++) {
            if (pkt.timestamp - stats.timestamps[i] <= windowMs_) count++;
        }

        if (count > pktThreshold_) {
            std::cout << "[ALERT] High traffic from IP: " << pkt.srcIP
                << " (" << count << " packets in " << windowMs_ << "ms)\n";
        }
    }
};

// ------------------------
// Traffic Simulator
// ------------------------
//Simulate network traffic by generating random packets.
//Generates realistic ish traffic with random IPs and ports.
//Two instances are created to simulate concurrent sources.
class TrafficSimulator {
private:
    ThreadSafeQueue<Packet>& queue_;
    std::atomic<bool>& running_;
    std::mt19937 rng_;
    std::uniform_int_distribution<int> ipDist_;
    std::uniform_int_distribution<int> portDist_;
    std::uniform_int_distribution<int> sizeDist_;
public:
    TrafficSimulator(ThreadSafeQueue<Packet>& q, std::atomic<bool>& run)
        : queue_(q), running_(run), rng_(std::random_device{}()),
        ipDist_(1, 255), portDist_(1024, 65535), sizeDist_(40, 1500) {
    }

    void operator()() {
        while (running_) {
            Packet pkt{
                std::to_string(ipDist_(rng_)) + "." + std::to_string(ipDist_(rng_)) + "." +
                std::to_string(ipDist_(rng_)) + "." + std::to_string(ipDist_(rng_)),
                std::to_string(ipDist_(rng_)) + "." + std::to_string(ipDist_(rng_)) + "." +
                std::to_string(ipDist_(rng_)) + "." + std::to_string(ipDist_(rng_)),
                static_cast<uint16_t>(portDist_(rng_)),
                static_cast<uint16_t>(portDist_(rng_)),
                static_cast<size_t>(sizeDist_(rng_)),
                duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count()
            };
            queue_.push(pkt);
            std::this_thread::sleep_for(milliseconds(10));
        }
    }
};

// ------------------------
// Worker Thread
// ------------------------
//Worker thread to process packets from the queue.
//Could spin very fast when queue is empty, wasting CPU; adding std::this_thread::sleep_for(1ms) would reduce load.
void packetWorker(ThreadSafeQueue<Packet>& queue, AnomalyDetector& detector, std::atomic<bool>& running) {
    Packet pkt;
    while (running) {
        if (queue.try_pop(pkt)) {
            detector.processPacket(pkt);
        }
    }
}

// ------------------------
// Main
// ------------------------
int main() {
    ThreadSafeQueue<Packet> packetQueue;
    std::atomic<bool> running(true);
    AnomalyDetector detector(5000, 20);

    // Start traffic simulators
    std::thread sim1(TrafficSimulator(packetQueue, running));
    std::thread sim2(TrafficSimulator(packetQueue, running));

    // Start worker threads
    std::thread worker1(packetWorker, std::ref(packetQueue), std::ref(detector), std::ref(running));
    std::thread worker2(packetWorker, std::ref(packetQueue), std::ref(detector), std::ref(running));

    // Run for 10 seconds
    std::this_thread::sleep_for(seconds(10));
    running = false;

    sim1.join();
    sim2.join();
    worker1.join();
    worker2.join();

    std::cout << "Simulation complete.\n";
    return 0;
}