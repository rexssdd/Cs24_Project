<?php

namespace App\Services;

class TcpPortProbe
{
    public function check(string $address, int $port): array
    {
        $host = str_contains($address, ':') ? "[{$address}]" : $address;
        $startedAt = microtime(true);
        $socket = @stream_socket_client(
            "tcp://{$host}:{$port}",
            $errorCode,
            $errorMessage,
            0.75,
            STREAM_CLIENT_CONNECT,
        );
        $elapsedMs = (int) round((microtime(true) - $startedAt) * 1000);

        if (is_resource($socket)) {
            fclose($socket);

            return ['state' => 'open', 'elapsed_ms' => $elapsedMs];
        }

        $state = match (true) {
            in_array($errorCode, [61, 111, 10061], true) => 'closed',
            in_array($errorCode, [60, 110, 10060], true) => 'filtered',
            default => 'unreachable',
        };

        return ['state' => $state, 'elapsed_ms' => $elapsedMs];
    }
}
