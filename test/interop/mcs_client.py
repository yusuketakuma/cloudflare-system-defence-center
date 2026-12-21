"""Exercise the real MCS self Connector through an isolated central peer."""
import base64
import errno
from email.message import Message
import io
import json
import os
from pathlib import Path
import socket
import ssl  # Load SSLSocket's real base class before forbidding subsequent network use.
import sys
import tempfile


def controls():
    assert sys.version_info[:2] == (3, 14)
    assert Path('/sys/fs/cgroup/memory.max').read_text().strip() == '268435456'
    assert Path('/sys/fs/cgroup/pids.max').read_text().strip() == '32'
    assert set(os.listdir('/sys/class/net')) <= {'lo'}
    assert set(os.environ) <= {'HOME', 'LANG', 'PATH', 'TMPDIR', 'TZ', 'MCS_ROOT', 'PYTHONDONTWRITEBYTECODE'}
    assert not Path('/Users').exists()
    for name in ('/source/forbidden', '/mcs/forbidden'):
        try:
            Path(name).write_text('forbidden')
        except OSError as error:
            assert error.errno in (errno.EROFS, errno.EACCES)
        else:
            raise AssertionError('SOURCE_WRITABLE')


def rpc(message):
    raw = json.dumps(message, separators=(',', ':'), allow_nan=False)
    assert len(raw.encode()) <= 65536
    print(raw, flush=True)
    line = sys.stdin.buffer.readline(65538)
    assert line.endswith(b'\n') and len(line) <= 65537, 'BRIDGE_RESPONSE_INVALID'
    value = json.loads(line)
    assert type(value) is dict and 'error' not in value, 'CENTRAL_PEER_REJECTED'
    return value


class Response(io.BytesIO):
    def __init__(self, result):
        super().__init__(base64.b64decode(result['body_base64'], validate=True))
        self.code = result['status']
        self.headers = Message()
        for key, value in result['headers'].items():
            self.headers[key] = value


class Opener:
    def __init__(self):
        self.lose_ack = self.corrupt_signature = False
        self.calls = 0

    def open(self, request, timeout):
        assert 0 < timeout <= 10
        headers = dict(request.header_items())
        if self.corrupt_signature:
            self.corrupt_signature = False
            key = next(key for key in headers if key.lower() == 'x-sdc-signature')
            headers[key] = '0' * 64
        self.calls += 1
        result = rpc({'op': 'request', 'url': request.full_url, 'method': request.get_method(),
                      'headers': headers, 'body_base64': base64.b64encode(request.data).decode('ascii')})
        if self.lose_ack:
            self.lose_ack = False
            raise OSError('SYNTHETIC_ACK_LOSS')
        return Response(result)


def forbidden(*args, **kwargs):
    raise AssertionError('REAL_NETWORK_OR_KEYCHAIN_FORBIDDEN')


def main():
    controls()
    socket.socket = forbidden
    socket.create_connection = forbidden
    sys.path[:0] = ['/mcs', '/mcs/mcs']
    import _mcs_path  # noqa: F401
    from adapters.sdc.connector import Connector
    from adapters.sdc.storage import Store
    from adapters.sdc.transport import Transport
    from adapters.sdc.keychain import KeychainCredentialStore
    from adapters.sdc.inventory_sender import endpoint_hash
    from adapters.sdc.telemetry import SECTIONS
    from adapters.sdc.telemetry_sender import TelemetrySender, initial_status
    KeychainCredentialStore.__init__ = forbidden

    initial = rpc({'op': 'init'})
    clock = [initial['now_ms'] / 1000]

    def advance():
        clock[0] = rpc({'op': 'advance', 'milliseconds': 600000})['now_ms'] / 1000

    results = []
    with tempfile.TemporaryDirectory(prefix='synthetic-interop-') as directory:
        with Store(Path(directory) / 'private', create_new=True, create=True) as store:
            store.write('endpoint.json', initial['endpoint'])
            assert store.customer is False
            transport = Transport(initial['endpoint'])
            opener = Opener()
            transport.opener = opener
            client = Connector(store, transport, clock=lambda: clock[0])
            enrollment = rpc({'op': 'enroll'})
            status = client.connect(enrollment['token'])
            assert status['state'] == 'claimed'
            facts = {'mcs_commit': 'a' * 40, 'loaded_commit': 'b' * 40, 'mode': 'hermes',
                     'mcs_process': 'running', 'python_version': '3.14.0', 'macos_version': '26.0',
                     'secret_canary': 'SYNTHETIC_MUST_NOT_BE_SENT'}
            calls = opener.calls
            assert client.tick(facts) == 'SDC_DISABLED' and opener.calls == calls
            assert rpc({'op': 'inspect'})['counts']['ingest_receipts'] == 0
            assert client.save_enrollment_consent(status) is True
            rpc({'op': 'approve', 'enrollment_id': enrollment['enrollment_id']})
            client.confirm()
            assert store.read('state.json')['enabled'] is True
            results.append('actual-console-enrollment-and-client-consent')

            assert client.tick(facts) == 'SDC_ACCEPTED'
            snapshot = rpc({'op': 'inspect'})
            assert snapshot['counts']['ingest_receipts'] == 1
            assert snapshot['devices'][0]['highest_sequence'] == 1
            assert snapshot['devices'][0]['observation_status'] == 'clock_untrusted'
            assert snapshot['observations'] == [{'installed_commit': None, 'loaded_commit': None,
                                                'mode': None, 'process': None}]
            assert store.read('state.json')['clock_status'] == 'ok'
            advance()
            assert client.tick(facts) == 'SDC_ACCEPTED'
            snapshot = rpc({'op': 'inspect'})
            assert snapshot['counts']['ingest_receipts'] == 2
            assert snapshot['devices'][0]['highest_sequence'] == 2
            assert snapshot['devices'][0]['observation_status'] == 'normal'
            assert snapshot['observations'] == [{'installed_commit': 'a' * 40, 'loaded_commit': 'b' * 40,
                                                'mode': 'hermes', 'process': 'running'}]
            results.append('python-signature-and-heartbeat-observation')

            data_dir = Path(directory) / 'data'
            data_dir.mkdir()
            now = clock[0]
            health = {'overall': 'degraded', 'run_status': 'partial', 'state_reasons': ['extract_backlog'],
                      'backup': {'local': {'state': 'ok'}}, 'last_ok_at': now - 120,
                      'disk_free_mb': 8192, 'ledger_bytes': 1048576, 'ledger_free_bytes': 4096,
                      'ledger_wal_bytes': 2048, 'snapshot_age_s': 30, 'manual_backup_bytes': 8192,
                      'semantic_jobs': {'pending': 3, 'oldest_age_s': 90},
                      'extract_qc_jobs': {'pending': 1, 'oldest_age_s': 20},
                      'cards': {'pending': 2, 'oldest_pending_age_s': 40, 'renders_queued': 1,
                                'renders_unknown': 0, 'attempts_unsettled': 2},
                      'extract_v2_coverage': {'current': 850, 'eligible': 1000, 'poison_gated': 12}}
            (data_dir / 'health.json').write_text(json.dumps(health, separators=(',', ':')), encoding='utf-8')
            log_records = [
                {'event': 'collector_cycle', 'ts': now - 60},
                {'event': 'extract_loop_error', 'ts': now - 30},
            ]
            (data_dir / 'mcs.log').write_text(''.join(json.dumps(record, separators=(',', ':')) + '\n' for record in log_records), encoding='utf-8')
            state = store.read('state.json')
            revision = '11111111-1111-4111-8111-111111111111'
            policy = {'schema_version': 'sdc.telemetry.policy.v1', 'enabled': True,
                      'consent_revision': 'sdc-device-telemetry-v1', 'sections': list(SECTIONS),
                      'revision': revision, 'approved_at': int(now * 1000), 'device_id': state['device_id'],
                      'endpoint_hash': endpoint_hash(initial['endpoint'])}
            store.write('telemetry-policy.json', policy)
            store.write('telemetry-status.json', initial_status(revision))
            telemetry_facts = {**facts, 'llm_health': 'ok', 'llm_slots_total': 2, 'llm_slots_busy': 1}
            telemetry = TelemetrySender(store, transport, clock=lambda: clock[0], data_dir=str(data_dir))
            assert telemetry.tick(telemetry_facts) == 'SDC_TELEMETRY_ACCEPTED'
            snapshot = rpc({'op': 'inspect'})
            assert snapshot['counts']['device_telemetry_reports'] == 1
            assert snapshot['counts']['device_telemetry_metrics'] == 1
            assert snapshot['counts']['device_telemetry_activity'] == 1
            received = snapshot['telemetry']['reports'][0]
            assert set(received['sections']) == set(SECTIONS)
            assert 'SYNTHETIC_MUST_NOT_BE_SENT' not in json.dumps(received['sections'], sort_keys=True)
            metrics = snapshot['telemetry']['metrics'][0]
            assert metrics['errors_total'] == 1
            assert metrics['disk_free_mb'] == 8192
            assert metrics['semantic_pending'] == 3
            assert metrics['installed_commit'] == 'a' * 40
            assert metrics['health_overall'] == 'degraded'
            assert metrics['run_status'] == 'partial'
            assert snapshot['telemetry']['activity'][0]['last_report_id'] == received['report_id']
            assert store.read('telemetry-status.json')['outbox_entries'] == 0
            results.append('python-telemetry-report-accepted-and-normalized')

            advance()
            opener.lose_ack = True
            assert client.tick(facts) == 'SDC_RETRY_LATER'
            pending = store.read('state.json')['sending']
            assert 'SYNTHETIC_MUST_NOT_BE_SENT' not in pending
            assert rpc({'op': 'inspect'})['counts']['ingest_receipts'] == 3
            advance()
            assert client.tick(facts) == 'SDC_ACCEPTED'
            assert rpc({'op': 'inspect'})['counts']['ingest_receipts'] == 3
            assert store.read('state.json')['sending'] is None
            results.append('lost-ack-replays-same-event-without-duplicate-storage')

            advance()
            rpc({'op': 'fail-next', 'kind': 'commit'})
            assert client.tick(facts) == 'SDC_RETRY_LATER'
            assert rpc({'op': 'inspect'})['counts']['ingest_receipts'] == 3
            advance()
            assert client.tick(facts) == 'SDC_ACCEPTED'
            assert rpc({'op': 'inspect'})['counts']['ingest_receipts'] == 4
            results.append('storage-failure-retains-and-retries-pending-event')

            advance()
            opener.corrupt_signature = True
            assert client.tick(facts) == 'SDC_REQUEST_DENIED'
            assert rpc({'op': 'inspect'})['counts']['ingest_receipts'] == 4
            calls = opener.calls
            assert client.tick(facts) == 'SDC_DISABLED' and opener.calls == calls
            client.resume()
            assert client.tick(facts) == 'SDC_ACCEPTED'
            results.append('authentication-denial-holds-until-explicit-resume')

            assert client.disconnect() is True
            calls = opener.calls
            assert client.tick(facts) == 'SDC_DISABLED' and opener.calls == calls
            assert rpc({'op': 'inspect'})['devices'][0]['state'] == 'suspended'
            results.append('explicit-disconnect-stops-further-sends')

    print(json.dumps({'op': 'finished', 'result': {'pass': True, 'checks': results,
          'python_version': sys.version.split()[0], 'sandbox_controls': 'pass'}}), flush=True)


if __name__ == '__main__':
    main()
