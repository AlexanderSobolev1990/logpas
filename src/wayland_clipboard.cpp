#include "wayland_clipboard.hpp"
#include "io.hpp"
#include <dlfcn.h>
#include <sys/un.h>
#include <fcntl.h>
#include <atomic>
#include <array>
#include <cstring>
#include <cstdlib>
#include <thread>
#include <algorithm>

namespace {
using Clock = BootClock;
using Deadline = Clock::time_point;

// Stable libwayland C ABI, loaded at runtime so X11/headless installations do
// not need Wayland development packages. Protocol layouts follow:
// wayland-protocols/staging/ext-data-control/ext-data-control-v1.xml and
// wlr-protocols/unstable/wlr-data-control-unstable-v1.xml.
struct Interface;
struct Message { const char* name; const char* signature; const Interface** types; };
struct Interface {
    const char* name;
    int version, method_count;
    const Message* methods;
    int event_count;
    const Message* events;
};
struct Protocol {
    Interface manager, device, source, offer;
    const Interface* source_type[1];
    const Interface* offer_type[1];
    const Interface* device_seat_types[2];
    Message manager_methods[3], device_methods[3], device_events[4];
    Message source_methods[2], source_events[2], offer_methods[2], offer_events[1];
    Protocol(bool ext, const Interface* seat) {
        source_type[0] = &source; offer_type[0] = &offer;
        device_seat_types[0] = &device; device_seat_types[1] = seat;
        manager_methods[0] = {"create_data_source", "n", source_type};
        manager_methods[1] = {"get_data_device", "no", device_seat_types};
        manager_methods[2] = {"destroy", "", nullptr};
        device_methods[0] = {"set_selection", "?o", source_type};
        device_methods[1] = {"destroy", "", nullptr};
        device_methods[2] = {"set_primary_selection", ext ? "?o" : "2?o", source_type};
        device_events[0] = {"data_offer", "n", offer_type};
        device_events[1] = {"selection", "?o", offer_type};
        device_events[2] = {"finished", "", nullptr};
        device_events[3] = {"primary_selection", ext ? "?o" : "2?o", offer_type};
        source_methods[0] = {"offer", "s", nullptr};
        source_methods[1] = {"destroy", "", nullptr};
        source_events[0] = {"send", "sh", nullptr};
        source_events[1] = {"cancelled", "", nullptr};
        offer_methods[0] = {"receive", "sh", nullptr};
        offer_methods[1] = {"destroy", "", nullptr};
        offer_events[0] = {"offer", "s", nullptr};
        manager = {ext ? "ext_data_control_manager_v1" : "zwlr_data_control_manager_v1",
                   ext ? 1 : 2, 3, manager_methods, 0, nullptr};
        device = {ext ? "ext_data_control_device_v1" : "zwlr_data_control_device_v1",
                  ext ? 1 : 2, 3, device_methods, 4, device_events};
        source = {ext ? "ext_data_control_source_v1" : "zwlr_data_control_source_v1",
                  1, 2, source_methods, 2, source_events};
        offer = {ext ? "ext_data_control_offer_v1" : "zwlr_data_control_offer_v1",
                 1, 2, offer_methods, 1, offer_events};
    }
};
class Api {
public:
    Api() {
        library_ = dlopen("libwayland-client.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!library_) throw std::runtime_error("libwayland-client is unavailable");
        try {
#define LOAD(member, name) member = reinterpret_cast<decltype(member)>(symbol(name))
            LOAD(connect_fd, "wl_display_connect_to_fd");
            LOAD(disconnect, "wl_display_disconnect");
            LOAD(get_fd, "wl_display_get_fd");
            LOAD(flush, "wl_display_flush");
            LOAD(prepare_read, "wl_display_prepare_read");
            LOAD(cancel_read, "wl_display_cancel_read");
            LOAD(read_events, "wl_display_read_events");
            LOAD(dispatch_pending, "wl_display_dispatch_pending");
            LOAD(construct, "wl_proxy_marshal_constructor_versioned");
            LOAD(marshal, "wl_proxy_marshal");
            LOAD(add_listener, "wl_proxy_add_listener");
            LOAD(destroy, "wl_proxy_destroy");
#undef LOAD
            registry = static_cast<const Interface*>(symbol("wl_registry_interface"));
            seat = static_cast<const Interface*>(symbol("wl_seat_interface"));
            callback = static_cast<const Interface*>(symbol("wl_callback_interface"));
            ext.reset(new Protocol(true, seat)); wlr.reset(new Protocol(false, seat));
        } catch (...) { dlclose(library_); throw; }
    }
    ~Api() { dlclose(library_); }
    void* (*connect_fd)(int) = nullptr;
    void (*disconnect)(void*) = nullptr;
    int (*get_fd)(void*) = nullptr;
    int (*flush)(void*) = nullptr;
    int (*prepare_read)(void*) = nullptr;
    void (*cancel_read)(void*) = nullptr;
    int (*read_events)(void*) = nullptr;
    int (*dispatch_pending)(void*) = nullptr;
    void* (*construct)(void*, std::uint32_t, const Interface*, std::uint32_t, ...) = nullptr;
    void (*marshal)(void*, std::uint32_t, ...) = nullptr;
    int (*add_listener)(void*, void (**)(void), void*) = nullptr;
    void (*destroy)(void*) = nullptr;
    const Interface *registry = nullptr, *seat = nullptr, *callback = nullptr;
    std::unique_ptr<Protocol> ext, wlr;
private:
    void* symbol(const char* name) {
        void* result = dlsym(library_, name);
        if (!result) throw std::runtime_error("incomplete libwayland-client API");
        return result;
    }
    void* library_ = nullptr;
};
Api& api() { static Api value; return value; }

struct Proxy {
    Api& api;
    void* ptr = nullptr;
    explicit Proxy(Api& value) : api(value) {}
    ~Proxy() { if (ptr) api.destroy(ptr); }
    void set(void* value) {
        if (!value) throw std::runtime_error("cannot create Wayland object");
        ptr = value;
    }
    template<class Listener> void listen(const Listener& listener, void* data) {
        if (api.add_listener(ptr, reinterpret_cast<void (**)(void)>(const_cast<Listener*>(&listener)), data) != 0)
            throw std::runtime_error("cannot listen to Wayland object");
    }
};
Deadline limit(Deadline budget) { return std::min(budget, Clock::now() + std::chrono::seconds(2)); }
void check_deadline(Deadline deadline, bool finishing) {
    if ((!finishing && interruption_signal()) || Clock::now() >= deadline)
        throw std::runtime_error("Wayland clipboard deadline exceeded");
}

class Connection {
public:
    Connection(Deadline deadline, bool finishing)
        : api_(api()), display_(api_), registry_(api_), seat_(api_), manager_(api_), device_(api_), source_(api_),
          deadline_(deadline), finishing_(finishing) {
        const char* display = std::getenv("WAYLAND_DISPLAY");
        const char* runtime = std::getenv("XDG_RUNTIME_DIR");
        const std::string name = display && *display ? display : "wayland-0";
        const std::string path = name.front() == '/' ? name :
            runtime && *runtime ? std::string(runtime) + "/" + name : "";
        sockaddr_un address{}; address.sun_family = AF_UNIX;
        if (path.empty() || path.size() >= sizeof(address.sun_path))
            throw std::runtime_error("invalid Wayland socket path");
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) throw std::runtime_error("cannot open Wayland socket");
        if (connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            close(fd); throw std::runtime_error("cannot connect to Wayland compositor");
        }
        struct ucred peer{};
        socklen_t peer_size = sizeof(peer);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0 || peer.uid != getuid()) {
            close(fd); throw std::runtime_error("Wayland compositor belongs to another user");
        }
        // connect_to_fd takes ownership even when it fails.
        display_.ptr = api_.connect_fd(fd);
        if (!display_.ptr) throw std::runtime_error("cannot initialize Wayland connection");
        registry_.set(api_.construct(display_.ptr, 1, api_.registry, 1, nullptr));
        static const RegistryListener registry_listener{global, global_remove};
        registry_.listen(registry_listener, this);
        roundtrip();
        protocol_ = ext_name_ ? api_.ext.get() : api_.wlr.get();
        const auto manager_name = ext_name_ ? ext_name_ : wlr_name_;
        version_ = ext_name_ ? 1u : std::min(wlr_version_, 2u);
        if (!manager_name || !seat_name_) throw std::runtime_error("Wayland data-control protocol is unavailable");
        seat_.set(api_.construct(registry_.ptr, 0, api_.seat, 1, seat_name_, api_.seat->name, 1u, nullptr));
        static const SeatListener seat_listener{seat_capabilities, seat_name};
        seat_.listen(seat_listener, this);
        manager_.set(api_.construct(registry_.ptr, 0, &protocol_->manager, version_,
                                   manager_name, protocol_->manager.name, version_, nullptr));
        device_.set(api_.construct(manager_.ptr, 1, &protocol_->device, version_, nullptr, seat_.ptr));
        static const DeviceListener device_listener{data_offer, selection, finished, primary_selection};
        device_.listen(device_listener, this);
        roundtrip();
    }
    virtual ~Connection() = default;
    bool primary_supported() const { return primary_announced_; }
    void roundtrip() {
        bool done = false;
        Proxy callback(api_);
        callback.set(api_.construct(display_.ptr, 0, api_.callback, 1, nullptr));
        static const CallbackListener listener{sync_done};
        callback.listen(listener, &done);
        while (!done) pump(deadline_);
    }
    void pump(Deadline deadline) {
        check_deadline(deadline, finishing_);
        while (api_.prepare_read(display_.ptr) != 0) {
            if (api_.dispatch_pending(display_.ptr) < 0 || failed_)
                throw std::runtime_error("Wayland dispatch failed");
            check_deadline(deadline, finishing_);
        }
        const int flushed = api_.flush(display_.ptr);
        if (flushed < 0 && errno != EAGAIN) {
            api_.cancel_read(display_.ptr); throw std::runtime_error("Wayland flush failed");
        }
        pollfd event{api_.get_fd(display_.ptr), static_cast<short>(POLLIN | (flushed < 0 ? POLLOUT : 0)), 0};
        const int ready = poll(&event, 1, 20);
        if (ready > 0 && (event.revents & POLLIN)) {
            if (api_.read_events(display_.ptr) < 0) throw std::runtime_error("Wayland connection lost");
        } else api_.cancel_read(display_.ptr);
        if ((ready < 0 && errno != EINTR) || (event.revents & (POLLERR | POLLHUP | POLLNVAL)) ||
            api_.dispatch_pending(display_.ptr) < 0 || failed_)
            throw std::runtime_error("Wayland connection failed");
    }
    void set(bool primary, bool with_source) {
        api_.marshal(device_.ptr, primary ? 2u : 0u, with_source ? source_.ptr : nullptr);
        roundtrip();
    }
    bool read(bool primary, SecretBytes& value) {
        Offer* offer = selected_[primary ? 1 : 0];
        if (!offer) return true;
        if (offer->mime.empty()) return false;
        int pipes[2];
        if (pipe2(pipes, O_CLOEXEC | O_NONBLOCK) != 0) return false;
        OwnedFd reader(pipes[0]), writer(pipes[1]);
        api_.marshal(offer->proxy.ptr, 0u, offer->mime.c_str(), writer.get());
        writer.reset();
        // A sync flushes the receive request without depending on the owner
        // finishing the transfer. Large values are drained from the pipe below.
        roundtrip();
        for (;;) {
            check_deadline(deadline_, finishing_);
            char bytes[1024];
            const ssize_t count = ::read(reader.get(), bytes, sizeof(bytes));
            if (count > 0) {
                if (value.size() + static_cast<size_t>(count) > 65536) {
                    sodium_memzero(bytes, sizeof(bytes)); return false;
                }
                try { value.append(bytes, static_cast<size_t>(count)); }
                catch (...) { sodium_memzero(bytes, sizeof(bytes)); throw; }
                sodium_memzero(bytes, sizeof(bytes));
            } else if (!count) return true;
            else if (errno != EAGAIN && errno != EINTR) return false;
            else {
                pollfd event{reader.get(), POLLIN, 0};
                if (poll(&event, 1, 20) < 0 && errno != EINTR) return false;
            }
        }
    }
protected:
    void abandon() { shutdown(api_.get_fd(display_.ptr), SHUT_RDWR); }
    void create_source(void* data, void (*send)(void*, void*, const char*, int), void (*cancelled)(void*, void*)) {
        source_.set(api_.construct(manager_.ptr, 0, &protocol_->source, 1, nullptr));
        source_listener_ = {send, cancelled};
        source_.listen(source_listener_, data);
        for (const char* mime : {"text/plain;charset=utf-8", "text/plain", "UTF8_STRING"})
            api_.marshal(source_.ptr, 0u, mime);
    }
private:
    struct Display {
        Api& api;
        void* ptr = nullptr;
        explicit Display(Api& value) : api(value) {}
        ~Display() { if (ptr) api.disconnect(ptr); }
    };
    struct Offer {
        Proxy proxy;
        std::string mime;
        explicit Offer(Api& api) : proxy(api) {}
    };
    struct RegistryListener {
        void (*global)(void*, void*, std::uint32_t, const char*, std::uint32_t);
        void (*remove)(void*, void*, std::uint32_t);
    };
    struct SeatListener { void (*capabilities)(void*, void*, std::uint32_t); void (*name)(void*, void*, const char*); };
    struct CallbackListener { void (*done)(void*, void*, std::uint32_t); };
    struct DeviceListener {
        void (*offer)(void*, void*, void*);
        void (*selection)(void*, void*, void*);
        void (*finished)(void*, void*);
        void (*primary)(void*, void*, void*);
    };
    struct SourceListener { void (*send)(void*, void*, const char*, int); void (*cancelled)(void*, void*); };
    struct OfferListener { void (*offer)(void*, void*, const char*); };
    static void global(void* data, void*, std::uint32_t name, const char* interface, std::uint32_t version) {
        auto& self = *static_cast<Connection*>(data);
        if (!std::strcmp(interface, "wl_seat") && !self.seat_name_) self.seat_name_ = name;
        if (!std::strcmp(interface, "ext_data_control_manager_v1") && version) self.ext_name_ = name;
        if (!std::strcmp(interface, "zwlr_data_control_manager_v1") && version) {
            self.wlr_name_ = name; self.wlr_version_ = version;
        }
    }
    static void global_remove(void*, void*, std::uint32_t) {}
    static void seat_capabilities(void*, void*, std::uint32_t) {}
    static void seat_name(void*, void*, const char*) {}
    static void sync_done(void* data, void*, std::uint32_t) { *static_cast<bool*>(data) = true; }
    static void offer_mime(void* data, void*, const char* mime) {
        auto& offer = *static_cast<Offer*>(data);
        try {
            if (std::strlen(mime) > 256) return;
            if (offer.mime.empty() || !std::strcmp(mime, "text/plain;charset=utf-8") ||
                (!std::strcmp(mime, "text/plain") && offer.mime != "text/plain;charset=utf-8"))
                offer.mime = mime;
        } catch (...) { /* An unrepresentable offer cannot be read safely. */ }
    }
    static void data_offer(void* data, void*, void* proxy) {
        auto& self = *static_cast<Connection*>(data);
        try {
            std::unique_ptr<Offer> offer(new Offer(self.api_));
            offer->proxy.set(proxy); proxy = nullptr;
            static const OfferListener listener{offer_mime};
            offer->proxy.listen(listener, offer.get());
            if (self.offers_.size() >= 32) throw std::runtime_error("too many Wayland offers");
            self.offers_.push_back(std::move(offer));
        } catch (...) { if (proxy) self.api_.destroy(proxy); self.failed_ = true; }
    }
    void select(bool primary, void* proxy) {
        auto& selected = selected_[primary ? 1 : 0];
        Offer* previous = selected;
        selected = nullptr;
        for (auto& offer : offers_) if (offer->proxy.ptr == proxy) selected = offer.get();
        if (proxy && !selected) { failed_ = true; return; }
        if (previous && previous != selected_[0] && previous != selected_[1]) {
            api_.marshal(previous->proxy.ptr, 1u);
            for (auto it = offers_.begin(); it != offers_.end(); ++it)
                if (it->get() == previous) { offers_.erase(it); break; }
        }
    }
    static void selection(void* data, void*, void* proxy) { static_cast<Connection*>(data)->select(false, proxy); }
    static void primary_selection(void* data, void*, void* proxy) {
        auto& self = *static_cast<Connection*>(data); self.primary_announced_ = true; self.select(true, proxy);
    }
    static void finished(void* data, void*) { static_cast<Connection*>(data)->failed_ = true; }
    Api& api_;
    Display display_;
    Proxy registry_, seat_, manager_, device_, source_;
    std::vector<std::unique_ptr<Offer>> offers_;
    std::array<Offer*, 2> selected_{{nullptr, nullptr}};
    Protocol* protocol_ = nullptr;
    std::uint32_t seat_name_ = 0, ext_name_ = 0, wlr_name_ = 0, wlr_version_ = 0, version_ = 0;
    bool failed_ = false, primary_announced_ = false;
    SourceListener source_listener_{};
    Deadline deadline_;
    bool finishing_;
};

class Owner : public Connection {
public:
    Owner(bool primary, SecretView value, Deadline deadline, bool finishing)
        : Connection(deadline, finishing), retention_(Clock::now() + std::chrono::seconds(180)) {
        if (primary && !primary_supported()) throw std::runtime_error("Wayland PRIMARY selection is unavailable");
        value_.append(value.data(), value.size());
        create_source(this, send, cancelled);
        set(primary, true);
        worker_ = std::thread([this] {
            try {
                while (!stopping_ && Clock::now() < retention_)
                    pump(std::min(retention_, Clock::now() + std::chrono::seconds(2)));
            } catch (...) {}
            value_.clear();
            abandon();
        });
    }
    ~Owner() override { stopping_ = true; if (worker_.joinable()) worker_.join(); }
private:
    static void send(void* data, void*, const char*, int fd) {
        auto& self = *static_cast<Owner*>(data);
        OwnedFd output(fd);
        const int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) return;
        try {
            const auto deadline = Clock::now() + std::chrono::seconds(2);
            size_t offset = 0;
            while (!self.stopping_ && !interruption_signal() && offset < self.value_.size()) {
                if (Clock::now() >= deadline) break;
                const ssize_t count = ::write(fd, self.value_.data() + offset, self.value_.size() - offset);
                if (count > 0) offset += static_cast<size_t>(count);
                else if (count < 0 && (errno == EAGAIN || errno == EINTR)) {
                    pollfd event{fd, POLLOUT, 0};
                    if (poll(&event, 1, 20) < 0 && errno != EINTR) break;
                } else break;
            }
        } catch (...) { /* Always close the receiver's descriptor. */ }
    }
    static void cancelled(void* data, void*) { static_cast<Owner*>(data)->stopping_ = true; }
    SecretBytes value_;
    Deadline retention_;
    std::atomic<bool> stopping_{false};
    std::thread worker_;
};
}

struct WaylandClipboard::Impl { std::array<std::unique_ptr<Owner>, 2> owners; };
WaylandClipboard::WaylandClipboard() = default;
WaylandClipboard::~WaylandClipboard() = default;
bool WaylandClipboard::available() {
    try { Connection probe(limit(Deadline::max()), false); return true; }
    catch (...) { return false; }
}
bool WaylandClipboard::write(bool primary, SecretView value, bool finishing, Deadline budget) {
    try {
        if (!impl_) impl_.reset(new Impl);
        if (value.size()) {
            std::unique_ptr<Owner> owner(new Owner(primary, value, limit(budget), finishing));
            impl_->owners[primary ? 1 : 0] = std::move(owner);
        } else {
            Connection connection(limit(budget), finishing);
            if (primary && !connection.primary_supported()) return true;
            connection.set(primary, false);
            impl_->owners[primary ? 1 : 0].reset();
        }
        return true;
    } catch (...) { return false; }
}
bool WaylandClipboard::read(bool primary, SecretBytes& value, bool finishing, Deadline budget) {
    try { Connection connection(limit(budget), finishing); return connection.read(primary, value); }
    catch (...) { return false; }
}
void WaylandClipboard::forget(bool primary) {
    if (impl_) impl_->owners[primary ? 1 : 0].reset();
}
