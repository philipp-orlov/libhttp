// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>
#include <utility>

namespace http {

// The body of an answer that is written piece by piece. A handler makes one, puts it into HttpResponse::stream before it
// calls `done`, and writes from then on. Unlike StreamingConnection every byte is kept until the peer takes it, and the
// connection serves its next request after end(): HTTP/1.1 sends chunks (or the bytes as they are, when the handler set
// a Content-Length), HTTP/1.0 closes at the end, HTTP/2 sends DATA frames.
//
// Everything here is for the thread of the connection's loop (HttpContext::loop()).
class ResponseStream
{
public:
    // After `done`: false when the peer was gone by then, so that nothing here runs or sends any more.
    bool open() const { return controlFunction_ != nullptr && !detached_; }
    // False once the answer has ended or its connection is gone.
    bool write(std::string_view data) { return control(Control::Write, data) != 0; }
    // The bytes that wait because the peer reads slower than this side writes.
    size_t bufferedBytes() const { return control(Control::Buffered); }
    // The body is complete.
    void end() { control(Control::End); }
    // The body cannot be completed: the connection (or the HTTP/2 stream) is cut, so the peer sees that it is not whole.
    // Before `done`: the peer gets no answer at all.
    void abort()
    {
        failed_ = true;
        control(Control::Abort);
    }
    bool failed() const { return failed_; }
    // Seconds without a write after which the connection closes; 0: never. (Not HTTP/2, where the connection has its own.)
    void idleTimeout(int seconds) { control(Control::IdleTimeout, {}, seconds); }
    // Runs from the loop when all that bufferedBytes() counted is written.
    void onDrained(std::function<void()> handler) { onDrained_ = std::move(handler); }
    // Runs once when the peer is gone before end(). Not after end() or abort().
    void onClose(std::function<void()> handler) { onClose_ = std::move(handler); }

    // --- internal wiring, used by the connection ---
    enum class Control : uint8_t
    {
        Write,
        Buffered,
        End,
        Abort,
        IdleTimeout
    };
    void bind(std::function<size_t(Control, std::string_view, int)> controlFunction)
    {
        controlFunction_ = std::move(controlFunction);
    }
    // The connection's side is gone: nothing reaches it from now on. The callbacks stay until releaseCallbacks(), as one of
    // them may be running.
    void detach() { detached_ = true; }
    std::function<void()>& drainedCallback() { return onDrained_; }
    std::function<void()>& closeCallback() { return onClose_; }
    void releaseCallbacks()
    {
        controlFunction_ = nullptr;
        onDrained_ = nullptr;
        onClose_ = nullptr;
    }

private:
    size_t control(Control what, std::string_view data = {}, int number = 0) const
    {
        return open() ? controlFunction_(what, data, number) : 0;
    }

    std::function<size_t(Control, std::string_view, int)> controlFunction_;
    std::function<void()> onDrained_;
    std::function<void()> onClose_;
    bool failed_ = false;
    bool detached_ = false;
};

}  // namespace http
