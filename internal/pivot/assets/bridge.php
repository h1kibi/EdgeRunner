<?php
// Minimal relay endpoint. The access token, header name and expiry are
// generated per deployment. Any mismatch returns a plain 404 page.
$__token  = '__BRIDGE_TOKEN__';
$__header = '__BRIDGE_HEADER__';
$__expiry = __BRIDGE_EXPIRY__;
$__mode   = '__BRIDGE_MODE__';

function __not_found() {
    http_response_code(404);
    header('Content-Type: text/html; charset=utf-8');
    echo "<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>";
    exit;
}

function __probe_error_state($errno, $error) {
    if (in_array((int) $errno, array(60, 110, 10060), true)) {
        return 'timeout';
    }
    $text = strtolower((string) $error);
    if (strpos($text, 'timed out') !== false || strpos($text, 'timeout') !== false) {
        return 'timeout';
    }
    return 'closed';
}

if (time() > $__expiry) {
    __not_found();
}
$__key = 'HTTP_' . strtoupper(str_replace('-', '_', $__header));
$__value = isset($_SERVER[$__key]) ? (string) $_SERVER[$__key] : '';
$__parts = explode('.', $__value);
if (count($__parts) !== 4) {
    __not_found();
}
list($__exp, $__action, $__target64, $__sig) = $__parts;
if ((int) $__exp > (int) $__expiry || (int) $__exp < time()) {
    __not_found();
}
$__message = $__exp . '.' . $__action . '.' . $__target64;
if (!hash_equals(hash_hmac('sha256', $__message, $__token), $__sig)) {
    __not_found();
}
$__target = base64_decode(strtr($__target64, '-_', '+/'), true);
if ($__target === false) {
    __not_found();
}
if ($__action === 'ping') {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    $__streaming = !in_array($__mode, array('oneshot'), true);
    echo json_encode(array(
        'ok' => true,
        'mode' => $__mode,
        'streaming' => $__streaming,
        'php' => PHP_VERSION,
    ));
    exit;
}
if ($__action === 'oneshot') {
    if ($__target === '') {
        __not_found();
    }
    $__payload = (string) file_get_contents('php://input', false, null, 0, 1048577);
    if (strlen($__payload) > 1048576) {
        http_response_code(413);
        exit;
    }
    $__errno = 0;
    $__error = '';
    $__upstream = @stream_socket_client('tcp://' . $__target, $__errno, $__error, 10);
    if ($__upstream === false) {
        http_response_code(502);
        exit;
    }
    if ($__payload !== '') {
        @fwrite($__upstream, $__payload);
    }
    @stream_socket_shutdown($__upstream, STREAM_SHUT_WR);
    header('Content-Type: application/octet-stream');
    header('Cache-Control: no-store');
    header('Content-Encoding: identity');
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
    while (!feof($__upstream)) {
        $__chunk = @fread($__upstream, 65536);
        if ($__chunk === false || $__chunk === '') {
            break;
        }
        echo $__chunk;
        @flush();
    }
    fclose($__upstream);
    exit;
}
if ($__action === 'half_down' || $__action === 'half_up' || $__action === 'half_close') {
    $__newline = strpos($__target, "\n");
    if ($__newline === false) {
        __not_found();
    }
    $__hostport = substr($__target, 0, $__newline);
    $__conn = substr($__target, $__newline + 1);
    if ($__hostport === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $__conn)) {
        __not_found();
    }
    $__prefix = sys_get_temp_dir() . '/artex_half_' . substr(hash('sha256', $__token), 0, 16) . '_' . $__conn;
    $__spool = $__prefix . '.up';
    $__eof = $__prefix . '.eof';

    if ($__action === 'half_up') {
        $__payload = (string) file_get_contents('php://input', false, null, 0, 1048577);
        if (strlen($__payload) > 1048576) {
            http_response_code(413);
            exit;
        }
        $__fp = @fopen($__spool, 'ab');
        if ($__fp === false) {
            http_response_code(500);
            exit;
        }
        @chmod($__spool, 0600);
        $__accepted = 0;
        if (flock($__fp, LOCK_EX)) {
            $__stat = fstat($__fp);
            $__size = isset($__stat['size']) ? (int) $__stat['size'] : 0;
            if ($__size + strlen($__payload) > 4194304) {
                flock($__fp, LOCK_UN);
                fclose($__fp);
                http_response_code(429);
                header('Content-Type: application/json');
                echo json_encode(array('accepted' => 0, 'error' => 'spool_limit'));
                exit;
            }
            $__offsetWrite = 0;
            $__length = strlen($__payload);
            while ($__offsetWrite < $__length) {
                $__written = fwrite($__fp, substr($__payload, $__offsetWrite));
                if ($__written === false || $__written === 0) {
                    break;
                }
                $__offsetWrite += $__written;
            }
            $__accepted = $__offsetWrite;
            fflush($__fp);
            flock($__fp, LOCK_UN);
        }
        fclose($__fp);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode(array('accepted' => $__accepted));
        exit;
    }

    if ($__action === 'half_close') {
        $__fp = @fopen($__eof, 'wb');
        if ($__fp === false) {
            http_response_code(500);
            exit;
        }
        @chmod($__eof, 0600);
        fclose($__fp);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode(array('closed' => true));
        exit;
    }

    @set_time_limit(0);
    @ignore_user_abort(true);
    $__errno = 0;
    $__error = '';
    $__upstream = @stream_socket_client('tcp://' . $__hostport, $__errno, $__error, 10);
    if ($__upstream === false) {
        http_response_code(502);
        exit;
    }
    @stream_set_blocking($__upstream, false);
    header('Content-Type: application/octet-stream');
    header('Cache-Control: no-store');
    header('Content-Encoding: identity');
    header('X-Accel-Buffering: no');
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
    @ob_flush();
    @flush();
    $__offset = 0;
    $__eofSent = false;
    $__last = time();
    while (true) {
        if (file_exists($__spool)) {
            $__fp = @fopen($__spool, 'c+b');
            if ($__fp !== false) {
                if (flock($__fp, LOCK_EX)) {
                    $__drained = true;
                    if (fseek($__fp, $__offset) === 0) {
                        while (!feof($__fp)) {
                            $__chunk = fread($__fp, 65536);
                            if ($__chunk === false) {
                                $__drained = false;
                                break;
                            }
                            if ($__chunk === '') {
                                if (!feof($__fp)) {
                                    $__drained = false;
                                }
                                break;
                            }
                            $__length = strlen($__chunk);
                            $__written = 0;
                            while ($__written < $__length) {
                                $__n = @fwrite($__upstream, substr($__chunk, $__written));
                                if ($__n === false || $__n === 0) {
                                    break;
                                }
                                $__written += $__n;
                                $__offset += $__n;
                                $__last = microtime(true);
                            }
                            if ($__written < $__length) {
                                $__drained = false;
                                break;
                            }
                        }
                    } else {
                        $__drained = false;
                    }
                    if ($__drained && feof($__fp) && @ftruncate($__fp, 0)) {
                        $__offset = 0;
                    }
                    flock($__fp, LOCK_UN);
                }
                fclose($__fp);
            }
        }
        if (!$__eofSent && file_exists($__eof)) {
            @stream_socket_shutdown($__upstream, STREAM_SHUT_WR);
            $__eofSent = true;
        }
        $__read = array($__upstream);
        $__write = null;
        $__except = null;
        $__ready = @stream_select($__read, $__write, $__except, 0, 200000);
        if ($__ready === false) {
            break;
        }
        if ($__ready > 0 && in_array($__upstream, $__read, true)) {
            $__chunk = @fread($__upstream, 65536);
            if ($__chunk === false) {
                break;
            }
            if ($__chunk === '') {
                if (feof($__upstream)) {
                    break;
                }
            } else {
                echo $__chunk;
                @flush();
                $__last = microtime(true);
            }
        }
        if (connection_aborted()) {
            break;
        }
        if (microtime(true) - $__last > 300) {
            break;
        }
    }
    @fclose($__upstream);
    @unlink($__spool);
    @unlink($__eof);
    exit;
}
if ($__action === 'probe') {
    $__ports = array();
    foreach (explode(',', (string) file_get_contents('php://input')) as $__port) {
        $__port = (int) trim($__port);
        if ($__port > 0 && $__port < 65536) {
            $__ports[] = $__port;
        }
        if (count($__ports) >= 32) {
            break;
        }
    }
    $__states = array();
    foreach ($__ports as $__port) {
        $__states[$__port] = 'closed';
    }
    $__sockets = array();
    $__targets = array();
    foreach ($__ports as $__port) {
        $__errno = 0;
        $__error = '';
        $__socket = @stream_socket_client('tcp://' . $__target . ':' . $__port, $__errno, $__error, 2, STREAM_CLIENT_ASYNC_CONNECT | STREAM_CLIENT_CONNECT);
        if ($__socket === false) {
            $__states[$__port] = __probe_error_state($__errno, $__error);
            continue;
        }
        $__sockets[] = $__socket;
        $__targets[(int) $__socket] = $__port;
    }
    $__deadline = microtime(true) + 3.0;
    while (count($__sockets) > 0 && microtime(true) < $__deadline) {
        $__read = null;
        $__write = $__sockets;
        $__except = $__sockets;
        $__left = $__deadline - microtime(true);
        if ($__left <= 0) {
            break;
        }
        $__seconds = (int) $__left;
        $__micros = (int) (($__left - $__seconds) * 1000000);
        $__ready = @stream_select($__read, $__write, $__except, $__seconds, $__micros);
        if ($__ready === false) {
            break;
        }
        if ($__ready === 0) {
            continue;
        }
        foreach ($__sockets as $__index => $__socket) {
            if (!in_array($__socket, $__write, true) && !in_array($__socket, $__except, true)) {
                continue;
            }
            $__port = $__targets[(int) $__socket];
            $__peer = @stream_socket_get_name($__socket, true);
            $__local = @stream_socket_get_name($__socket, false);
            if ($__peer !== false && $__local !== false) {
                $__states[$__port] = 'open';
            } else {
                $__states[$__port] = 'closed';
            }
            @fclose($__socket);
            unset($__sockets[$__index]);
        }
    }
    foreach ($__sockets as $__socket) {
        $__states[$__targets[(int) $__socket]] = 'timeout';
        @fclose($__socket);
    }
    header('Content-Type: application/json');
    echo json_encode((object) $__states);
    exit;
}
if ($__action !== 'connect' || $__target === '') {
    __not_found();
}
$__errno = 0;
$__error = '';
$__upstream = @stream_socket_client('tcp://' . $__target, $__errno, $__error, 10);
if ($__upstream === false) {
    http_response_code(502);
    exit;
}
header('Content-Type: application/octet-stream');
header('Cache-Control: no-store');
header('Content-Encoding: identity');
header('X-Accel-Buffering: no');
while (ob_get_level() > 0) {
    ob_end_flush();
}
$__input = fopen('php://input', 'rb');
stream_set_blocking($__input, false);
stream_set_blocking($__upstream, false);
$__openIn = true;
$__openOut = true;
$__last = microtime(true);
while ($__openIn || $__openOut) {
    $__read = array();
    $__write = array();
    if ($__openIn) {
        $__read[] = $__input;
    }
    if ($__openOut) {
        $__read[] = $__upstream;
    }
    $__except = null;
    $__ready = @stream_select($__read, $__write, $__except, 1);
    if ($__ready === false) {
        break;
    }
    foreach ($__read as $__stream) {
        $__chunk = @fread($__stream, 65536);
        if ($__chunk === false || ($__chunk === '' && feof($__stream))) {
            if ($__stream === $__input) {
                $__openIn = false;
                @stream_socket_shutdown($__upstream, STREAM_SHUT_WR);
            } else {
                $__openOut = false;
            }
            continue;
        }
        if ($__chunk === '') {
            continue;
        }
        $__last = microtime(true);
        if ($__stream === $__input) {
            @fwrite($__upstream, $__chunk);
        } else {
            echo $__chunk;
            @flush();
        }
    }
    if (microtime(true) - $__last > 300) {
        break;
    }
}
fclose($__input);
fclose($__upstream);
