import test from 'node:test';
import assert from 'node:assert/strict';
import evidence from './rc30-firewall-traffic.json' with { type: 'json' };

for (const [scope, mode, probes, stages] of [['afm', 1, 3, 6], ['combined', 2, 2, 12]]) {
  test(`recorded ${scope} enforcement isolates one source and restores both`, () => {
    assert.deepEqual(evidence[scope], {
      result: 'INSPECTED', mode,
      samples: [[probes, probes], [probes, 0], [probes, probes]],
      restored: true, stages, validated: true, proposalVerified: false
    });
  });
}

