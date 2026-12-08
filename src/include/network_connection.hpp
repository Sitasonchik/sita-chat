#pragma once

#include <thread>
#include <memory>
#include <iostream>
#include <string>
#include <vector>
#include <atomic>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <cstring>
#include <mutex>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <future>
#include <optional>
#include <functional>
#include <limits>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <miniupnpc/miniupnpc.h>
#include <miniupnpc/upnpcommands.h>
#include <miniupnpc/upnperrors.h>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <sys/time.h>
#endif

using namespace asio;
using tcp = asio::ip::tcp;

struct X509Deleter { void operator()(X509* x) const { X509_free(x); } };
struct EVPKeyDeleter { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
struct BIODeleter { void operator()(BIO* b) const { BIO_free(b); } };
struct EVPKeyCtxDeleter { void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); } };

using X509_ptr = std::unique_ptr<X509, X509Deleter>;
using EVPKey_ptr = std::unique_ptr<EVP_PKEY, EVPKeyDeleter>;
using BIO_ptr = std::unique_ptr<BIO, BIODeleter>;
using EVPKeyCtx_ptr = std::unique_ptr<EVP_PKEY_CTX, EVPKeyCtxDeleter>;

bool generate_secure_cert(std::string& out_cert_pem, std::string& out_key_pem, std::string& out_sha256_fingerprint);

class Net_IO {
public:
    Net_IO();
    ~Net_IO();

    bool EnableUPnP(uint16_t port, const std::string& description = "P2P Secure Node");
    std::string get_external_ip() const;
    std::string get_local_fingerprint() const;
    void set_expected_peer_fingerprint(const std::string& fp);
    
    void Close();
    // Zero disables only the read deadline; Send and connection setup use 15s.
    void set_socket_timeout(int seconds);
    // DNS names and literal IPv4/IPv6 share one DNS/TCP/TLS timeout.
    void Connect(const std::string& address, uint16_t port);
    void Listen(uint16_t port);
    void Send(const std::string& msg);
    std::string Receive();
    // Per-call read deadline; zero disables it without changing the default.
    std::string Receive(int timeout_seconds);
    bool isConnected() const;

private:
    static constexpr std::size_t max_message_size_ = 262144;
    struct Session;
    std::string receive_impl(std::optional<int> timeout_override);
    static bool constant_time_compare(const std::string& a, const std::string& b);
    static bool verify_certificate_pinning(const std::string& expected,
                                          asio::ssl::verify_context& ctx);
    void close_session(std::shared_ptr<Session> session);
    void start_connection(const std::string& address, uint16_t port, bool listening);
    void remove_upnp_mapping(); // Requires upnp_mutex_.

    asio::io_context io_context_;
    asio::ssl::context ssl_context_;
    asio::executor_work_guard<asio::io_context::executor_type> work_;
    std::thread io_thread_;
    // Session, its TLS stream and timers are accessed only on io_thread_.
    std::shared_ptr<Session> session_;
    std::atomic<bool> connected_{false};
    int timeout_seconds_ = 10;
    std::string local_fingerprint_;
    std::string expected_peer_fingerprint_;
    mutable std::mutex fingerprint_mutex_;
    std::mutex connection_mutex_;
    std::mutex send_mutex_;
    std::mutex recv_mutex_;
    mutable std::mutex upnp_mutex_;
    bool upnp_active_ = false;
    uint16_t upnp_port_ = 0;
    UPNPUrls upnp_urls_{};
    IGDdatas upnp_data_{};
    std::string external_ip_;
    std::string upnp_client_;
    std::string upnp_description_;
    std::chrono::steady_clock::time_point upnp_lease_expires_{};
};