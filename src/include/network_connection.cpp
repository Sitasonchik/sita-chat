#include "network_connection.hpp"

namespace {
template<class T, class F>
std::future<T> submit(asio::io_context& io, F&& action) {
    auto result = std::make_shared<std::promise<T>>();
    auto future = result->get_future();
    asio::post(io, [result, action = std::forward<F>(action)]() mutable {
        try { action(result); }
        catch (...) { result->set_exception(std::current_exception()); }
    });
    return future;
}

struct UPnPResources {
    UPNPDev* devices = nullptr;
    UPNPUrls urls{};
    ~UPnPResources() {
        if (devices) freeUPNPDevlist(devices);
        FreeUPNPUrls(&urls);
    }
};

std::string fingerprint(X509* cert, bool separators) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (!cert || X509_digest(cert, EVP_sha256(), digest, &size) != 1 || size != 32)
        return {};
    std::ostringstream out;
    for (unsigned int i = 0; i < size; ++i) {
        if (separators && i) out << ':';
        out << std::hex << std::setw(2) << std::setfill('0') << int(digest[i]);
    }
    return out.str();
}
}

bool generate_secure_cert(std::string& out_cert_pem, std::string& out_key_pem,
                          std::string& out_sha256_fingerprint) {
    EVPKeyCtx_ptr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 3072) <= 0) return false;
    EVP_PKEY* raw_key = nullptr;
    const int generated = EVP_PKEY_keygen(ctx.get(), &raw_key);
    EVPKey_ptr key(raw_key);
    if (generated <= 0 || !key) return false;
    X509_ptr cert(X509_new());
    unsigned char serial[8];
    if (!cert || RAND_bytes(serial, sizeof(serial)) != 1) return false;
    // Positive, nonzero serial; use all random bytes rather than only the first.
    serial[0] = (serial[0] & 0x7f) | 0x01;
    uint64_t serial_number = 0;
    for (auto byte : serial) serial_number = (serial_number << 8) | byte;
    if (X509_set_version(cert.get(), 2) != 1 ||
        ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), serial_number) != 1 ||
        !X509_gmtime_adj(X509_get_notBefore(cert.get()), 0) ||
        !X509_gmtime_adj(X509_get_notAfter(cert.get()), 86400L * 365) ||
        X509_set_pubkey(cert.get(), key.get()) != 1) return false;
    X509_NAME* name = X509_get_subject_name(cert.get());
    if (!name || X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("P2P Secure Network"), -1, -1, 0) != 1 ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("P2P Node"), -1, -1, 0) != 1 ||
        X509_set_issuer_name(cert.get(), name) != 1 ||
        X509_sign(cert.get(), key.get(), EVP_sha256()) <= 0) return false;
    auto fp = fingerprint(cert.get(), true);
    BIO_ptr cert_bio(BIO_new(BIO_s_mem()));
    BIO_ptr key_bio(BIO_new(BIO_s_mem()));
    if (fp.empty() || !cert_bio || !key_bio ||
        PEM_write_bio_X509(cert_bio.get(), cert.get()) != 1 ||
        PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0,
                                nullptr, nullptr) != 1) return false;
    char *cert_data = nullptr, *key_data = nullptr;
    const long cert_size = BIO_get_mem_data(cert_bio.get(), &cert_data);
    const long key_size = BIO_get_mem_data(key_bio.get(), &key_data);
    if (cert_size <= 0 || key_size <= 0 || !cert_data || !key_data) return false;
    std::string cert_pem(cert_data, static_cast<std::size_t>(cert_size));
    std::string key_pem(key_data, static_cast<std::size_t>(key_size));
    out_cert_pem.swap(cert_pem);
    out_key_pem.swap(key_pem);
    out_sha256_fingerprint.swap(fp);
    return true;
}

struct Net_IO::Session {
    asio::ssl::stream<tcp::socket> socket;
    tcp::acceptor acceptor;
    tcp::resolver resolver;
    asio::streambuf buffer{max_message_size_ + 1}; // Includes the newline delimiter.
    bool closed = false;

    Session(asio::io_context& io, asio::ssl::context& ssl)
            : socket(io, ssl), acceptor(io), resolver(io) {}
};

Net_IO::Net_IO()
    : ssl_context_(asio::ssl::context::tlsv13), work_(asio::make_work_guard(io_context_)) {
    ssl_context_.set_options(asio::ssl::context::default_workarounds |
                             asio::ssl::context::no_compression);
    if (SSL_CTX_set_ciphersuites(ssl_context_.native_handle(),
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256") != 1)
        throw std::runtime_error("Failed to configure TLS cipher suites");
    std::string cert, key;
    if (!generate_secure_cert(cert, key, local_fingerprint_))
        throw std::runtime_error("Failed to generate ephemeral TLS certificate");
    ssl_context_.use_certificate(asio::buffer(cert), asio::ssl::context::pem);
    ssl_context_.use_private_key(asio::buffer(key), asio::ssl::context::pem);
    if (SSL_CTX_check_private_key(ssl_context_.native_handle()) != 1)
        throw std::runtime_error("TLS private key does not match certificate");
    ssl_context_.set_verify_mode(asio::ssl::verify_peer | asio::ssl::verify_fail_if_no_peer_cert);
    io_thread_ = std::thread([this] { io_context_.run(); });
}

Net_IO::~Net_IO() {
    Close();
    work_.reset();
    if (io_thread_.joinable()) io_thread_.join();
}

void Net_IO::remove_upnp_mapping() {
    if (upnp_active_) {
        const auto port = std::to_string(upnp_port_);
        char client[64]{}, internal_port[6]{}, description[80]{}, enabled[4]{}, lease[16]{};
        // A lease may have expired and been replaced by another application.
        if (UPNP_GetSpecificPortMappingEntry(upnp_urls_.controlURL,
                upnp_data_.first.servicetype, port.c_str(), "TCP", nullptr,
                client, internal_port, description, enabled, lease) == UPNPCOMMAND_SUCCESS &&
            upnp_client_ == client && port == internal_port && upnp_description_ == description) {
            UPNP_DeletePortMapping(upnp_urls_.controlURL, upnp_data_.first.servicetype,
                                   port.c_str(), "TCP", nullptr);
        }
    }
    FreeUPNPUrls(&upnp_urls_);
    upnp_urls_ = {};
    upnp_data_ = {};
    upnp_active_ = false;
    upnp_port_ = 0;
    external_ip_.clear();
    upnp_client_.clear();
    upnp_description_.clear();
    upnp_lease_expires_ = {};
}

bool Net_IO::EnableUPnP(uint16_t port, const std::string& description) {
    if (!port) return false;
    std::lock_guard<std::mutex> lock(upnp_mutex_);
    if (upnp_active_ && upnp_port_ == port &&
            std::chrono::steady_clock::now() < upnp_lease_expires_) return true;
    remove_upnp_mapping();
    UPnPResources resources;
    int error = 0;
    resources.devices = upnpDiscover(2000, nullptr, nullptr, 0, 0, 2, &error);
    if (!resources.devices) return false;
    IGDdatas data{};
    char lan[64]{}, external[64]{};
#if MINIUPNPC_API_VERSION >= 18
    char wan[64]{};
    const int status = UPNP_GetValidIGD(resources.devices, &resources.urls, &data,
                                      lan, sizeof(lan), wan, sizeof(wan));
#else
    const int status = UPNP_GetValidIGD(resources.devices, &resources.urls, &data,
                                      lan, sizeof(lan));
#endif
    if (status != 1 || !resources.urls.controlURL || !data.first.servicetype[0] || !lan[0])
        return false;
    std::string external_ip;
    if (UPNP_GetExternalIPAddress(resources.urls.controlURL, data.first.servicetype,
                                  external) == UPNPCOMMAND_SUCCESS)
        external_ip = external;
    const auto port_text = std::to_string(port);
    char client[64]{}, internal_port[6]{}, existing_description[80]{}, enabled[4]{}, lease[16]{};
    // Fail closed on an occupied port or an unsupported/failed ownership query.
    // IGD v1 has no atomic create-if-absent; a concurrent router update is still possible.
    if (UPNP_GetSpecificPortMappingEntry(resources.urls.controlURL, data.first.servicetype,
            port_text.c_str(), "TCP", nullptr, client, internal_port,
            existing_description, enabled, lease) != 714) return false; // NoSuchEntryInArray
    unsigned char token[12];
    if (RAND_bytes(token, sizeof(token)) != 1) return false;
    std::ostringstream tag;
    tag << description.substr(0, 32) << " utiniyor-";
    for (auto byte : token)
        tag << std::hex << std::setw(2) << std::setfill('0') << int(byte);
    auto owned_description = tag.str();
    std::string owned_client = lan;
    if (UPNP_AddPortMapping(resources.urls.controlURL, data.first.servicetype,
            port_text.c_str(), port_text.c_str(), lan, owned_description.c_str(), "TCP",
            nullptr, "3600") != UPNPCOMMAND_SUCCESS) return false;
    // Never fall back to a permanent lease, even for routers returning error 725.
    upnp_client_.swap(owned_client);
    upnp_description_.swap(owned_description);
    upnp_lease_expires_ = std::chrono::steady_clock::now() + std::chrono::seconds(3600);
    upnp_urls_ = resources.urls;
    resources.urls = {};
    upnp_data_ = data;
    upnp_port_ = port;
    upnp_active_ = true;
    external_ip_.swap(external_ip);
    return true;
}

std::string Net_IO::get_external_ip() const {
    std::lock_guard<std::mutex> lock(upnp_mutex_);
    return external_ip_;
}
std::string Net_IO::get_local_fingerprint() const { return local_fingerprint_; }

void Net_IO::set_expected_peer_fingerprint(const std::string& fp) {
    std::string normalized;
    for (unsigned char c : fp) {
        if (c == ':') continue;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            throw std::invalid_argument("Fingerprint must contain SHA-256 hexadecimal digits");
        normalized += static_cast<char>(std::tolower(c));
    }
    if (!fp.empty() && normalized.size() != 64)
        throw std::invalid_argument("SHA-256 fingerprint must contain 64 hexadecimal digits");
    std::lock_guard<std::mutex> lock(fingerprint_mutex_);
    expected_peer_fingerprint_ = std::move(normalized);
}

void Net_IO::close_session(std::shared_ptr<Session> session) {
    // Own a copy: callers may pass session_, which is reset below.
    if (!session || session->closed) return;
    session->closed = true;
    session->resolver.cancel();
    asio::error_code ignored;
    session->acceptor.cancel(ignored);
    session->acceptor.close(ignored);
    session->socket.lowest_layer().cancel(ignored);
    session->socket.lowest_layer().shutdown(tcp::socket::shutdown_both, ignored);
    session->socket.lowest_layer().close(ignored);
    // Do not touch the buffer: an outstanding read still owns its prepared region.
    if (session_ == session) {
        connected_ = false;
        session_.reset();
    }
}

void Net_IO::Close() {
    submit<void>(io_context_, [this](auto result) {
        close_session(session_);
        connected_ = false;
        result->set_value();
    }).get();
    std::lock_guard<std::mutex> lock(upnp_mutex_);
    remove_upnp_mapping();
}

void Net_IO::set_socket_timeout(int seconds) {
    if (seconds < 0) throw std::invalid_argument("Socket timeout cannot be negative");
    submit<void>(io_context_, [this, seconds](auto result) {
        timeout_seconds_ = seconds;
        result->set_value();
    }).get();
}

void Net_IO::start_connection(const std::string& address, uint16_t port, bool listening) {
    std::lock_guard<std::mutex> lock(connection_mutex_);
    std::string expected;
    {
        std::lock_guard<std::mutex> fp_lock(fingerprint_mutex_);
        expected = expected_peer_fingerprint_;
    }
    auto outcome = submit<asio::error_code>(io_context_,
        [this, address, port, listening, expected](auto result) {
        close_session(session_);
        auto session = std::make_shared<Session>(io_context_, ssl_context_);
        session_ = session;
        auto timer = std::make_shared<asio::steady_timer>(io_context_);
        auto completed = std::make_shared<bool>(false);
        auto timed_out = std::make_shared<bool>(false);
        auto finish = [this, session, timer, result, completed, timed_out](asio::error_code ec) {
            if (*completed) return;
            *completed = true;
            timer->cancel();
            if (*timed_out) ec = asio::error::timed_out;
            if (!ec && session->closed) ec = asio::error::operation_aborted;
            if (ec) close_session(session);
            else connected_ = true;
            result->set_value(ec);
        };
        try {
            session->socket.set_verify_callback([expected](bool, asio::ssl::verify_context& ctx) {
                return verify_certificate_pinning(expected, ctx);
            });
            auto arm_timer = [this, session, timer, completed, timed_out] {
                {
                    const int seconds = timeout_seconds_ > 0 ? timeout_seconds_ : 15;
                    timer->expires_after(std::chrono::seconds(seconds));
                    timer->async_wait([this, session, completed, timed_out](asio::error_code ec) {
                        if (!ec && !*completed) {
                            *timed_out = true;
                            close_session(session);
                        }
                    });
                }
            };
            auto handshake = [this, session, listening, finish](asio::error_code ec) {
                if (!ec && session->closed) ec = asio::error::operation_aborted;
                if (!ec) session->socket.lowest_layer().set_option(tcp::no_delay(true), ec);
                if (!ec) session->socket.lowest_layer().set_option(asio::socket_base::keep_alive(true), ec);
                if (ec) { finish(ec); return; }
                session->socket.async_handshake(listening ? asio::ssl::stream_base::server :
                    asio::ssl::stream_base::client, finish);
            };
            if (listening) {
                session->acceptor.open(tcp::v4());
                session->acceptor.set_option(tcp::acceptor::reuse_address(true));
                session->acceptor.bind(tcp::endpoint(tcp::v4(), port));
                session->acceptor.listen(asio::socket_base::max_listen_connections);
                // Waiting for a peer is intentionally unbounded, but Close cancels it.
                session->acceptor.async_accept(session->socket.lowest_layer(),
                    [session, arm_timer, handshake](asio::error_code ec) {
                        asio::error_code ignored;
                        session->acceptor.close(ignored);
                        if (!ec && !session->closed) arm_timer();
                        handshake(ec);
                    });
            } else {
                asio::error_code parse_error;
                const auto addr = asio::ip::make_address(address, parse_error);
                arm_timer();
                if (!parse_error) {
                    session->socket.lowest_layer().async_connect(tcp::endpoint(addr, port), handshake);
                } else {
                    session->resolver.async_resolve(address, std::to_string(port),
                        [session, handshake, finish](asio::error_code ec,
                                                     tcp::resolver::results_type endpoints) {
                            if (!ec && session->closed) ec = asio::error::operation_aborted;
                            if (ec) { finish(ec); return; }
                            // async_connect owns its endpoint sequence and tries all DNS results.
                            asio::async_connect(session->socket.lowest_layer(), endpoints,
                                [handshake](asio::error_code error, const tcp::endpoint&) {
                                    handshake(error);
                                });
                        });
                }
            }
        } catch (...) {
            *completed = true;
            timer->cancel();
            close_session(session);
            throw;
        }
    }).get();
    if (outcome) throw std::runtime_error(std::string(listening ? "Listen/TLS failed: " :
                                                     "Connect/TLS failed: ") + outcome.message());
}

void Net_IO::Connect(const std::string& address, uint16_t port) {
    start_connection(address, port, false);
}
void Net_IO::Listen(uint16_t port) { start_connection({}, port, true); }

void Net_IO::Send(const std::string& msg) {
    if (msg.size() > max_message_size_ || msg.find('\n') != std::string::npos)
        throw std::invalid_argument("Message exceeds 256 KiB or contains a newline delimiter");
    std::lock_guard<std::mutex> lock(send_mutex_);
    auto payload = std::make_shared<std::string>(msg + '\n');
    submit<void>(io_context_, [this, payload](auto result) {
        auto session = session_;
        if (!connected_ || !session || session->closed) {
            result->set_exception(std::make_exception_ptr(std::runtime_error("Not connected")));
            return;
        }
        auto timer = std::make_shared<asio::steady_timer>(io_context_);
        auto completed = std::make_shared<bool>(false);
        const int seconds = timeout_seconds_ > 0 ? timeout_seconds_ : 15;
        timer->expires_after(std::chrono::seconds(seconds));
        timer->async_wait([this, session, completed](asio::error_code ec) {
            if (!ec && !*completed) close_session(session);
        });
        asio::async_write(session->socket, asio::buffer(*payload),
            [this, session, timer, payload, result, completed](asio::error_code ec, std::size_t) {
                *completed = true;
                timer->cancel();
                if (!ec && session->closed) ec = asio::error::operation_aborted;
                if (ec) {
                    close_session(session);
                    result->set_exception(std::make_exception_ptr(std::runtime_error("Send failed: " + ec.message())));
                } else result->set_value();
            });
    }).get();
}

std::string Net_IO::Receive() { return receive_impl(std::nullopt); }

std::string Net_IO::Receive(int timeout_seconds) {
    if (timeout_seconds < 0) throw std::invalid_argument("Read timeout cannot be negative");
    return receive_impl(timeout_seconds);
}

std::string Net_IO::receive_impl(std::optional<int> timeout_override) {
    std::lock_guard<std::mutex> lock(recv_mutex_);
    return submit<std::string>(io_context_, [this, timeout_override](auto result) {
        auto session = session_;
        if (!connected_ || !session) { result->set_value(""); return; }
        auto timer = std::make_shared<asio::steady_timer>(io_context_);
        auto completed = std::make_shared<bool>(false);
        const int seconds = timeout_override.value_or(timeout_seconds_);
        if (seconds > 0) {
            timer->expires_after(std::chrono::seconds(seconds));
            timer->async_wait([this, session, completed](asio::error_code ec) {
                if (!ec && !*completed) close_session(session);
            });
        }
        asio::async_read_until(session->socket, session->buffer, '\n',
            [this, session, timer, result, completed](asio::error_code ec, std::size_t bytes) {
                *completed = true;
                timer->cancel();
                if (ec || session->closed || bytes == 0 || bytes > max_message_size_ + 1) {
                    close_session(session);
                    result->set_value("");
                    return;
                }
                try {
                    std::string msg(bytes - 1, '\0');
                    std::istream input(&session->buffer);
                    if (!msg.empty()) input.read(&msg[0], static_cast<std::streamsize>(msg.size()));
                    input.get(); // Consume only this frame's delimiter, preserving read-ahead.
                    if (!msg.empty() && msg.back() == '\r') msg.pop_back();
                    result->set_value(std::move(msg));
                } catch (...) {
                    close_session(session);
                    result->set_exception(std::current_exception());
                }
            });
    }).get();
}

bool Net_IO::isConnected() const { return connected_.load(); }

bool Net_IO::constant_time_compare(const std::string& a, const std::string& b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

bool Net_IO::verify_certificate_pinning(const std::string& expected,
                                       asio::ssl::verify_context& ctx) {
    X509_STORE_CTX* store = ctx.native_handle();
    // Pin the actual peer (leaf), not whichever chain certificate triggered the callback.
    X509* cert = X509_STORE_CTX_get0_cert(store);
    const auto peer = fingerprint(cert, false);
    if (peer.empty()) return false;
    if (!expected.empty()) return constant_time_compare(expected, peer);
    // Compatibility mode: encryption without authenticated peer identity.
    if (X509_STORE_CTX_get_error_depth(store) == 0)
        std::cout << "[Security] Unauthenticated peer certificate SHA-256: "
                  << fingerprint(cert, true) << std::endl;
    return true;
}
