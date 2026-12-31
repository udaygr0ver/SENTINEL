import test from 'node:test';
import assert from 'node:assert/strict';
import { artifactsToCsv, artifactsToJsonl, extractTtps } from '../.test_dist/api.js';

test('extractTtps collects MITRE IDs from artifacts and narrative text', () => {
  const artifacts = [
    {
      timestamp: '2026-10-12T10:00:00Z',
      source_type: 'SIGMA_MATCH',
      host: 'WS01',
      user: 'alice',
      details: 'Matched rule (MITRE: T1059.001, T1490)',
      ioc_detected: 'RuleA',
    },
    {
      timestamp: '2026-10-12T10:01:00Z',
      source_type: 'EVTX_4698',
      host: 'WS01',
      user: 'SYSTEM',
      details: 'Scheduled Task Created (MITRE: T1053.005)',
      ioc_detected: null,
    },
  ];
  const ttps = extractTtps(artifacts, ['Observed follow-on T1078 usage in narrative.']);
  assert.deepEqual(ttps, ['T1053.005', 'T1059.001', 'T1078', 'T1490']);
});

test('artifactsToCsv and artifactsToJsonl escape fields deterministically', () => {
  const rows = [
    {
      timestamp: '2026-10-12T10:00:00Z',
      source_type: 'EVTX_4688',
      host: 'WS01',
      user: 'bob',
      details: 'cmd.exe /c "echo hi"',
      ioc_detected: '10.10.10.5',
    },
  ];
  const csv = artifactsToCsv(rows);
  assert.match(csv, /timestamp,source_type,host,user,ioc_detected,details/);
  assert.match(csv, /"cmd\.exe \/c ""echo hi"""/);

  const jsonl = artifactsToJsonl(rows);
  const parsed = JSON.parse(jsonl);
  assert.equal(parsed.ioc_detected, '10.10.10.5');
});
