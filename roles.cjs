'use strict';

const flags = ['action', 'information', 'state', 'persistent', 'denial'];
const answer = x => ['yes', 'no', 'unknown'].includes(x);
const key = x => typeof x === 'string' && /^[a-z][a-z0-9_-]{1,63}$/.test(x);
function check(ok, message) {
  if (!ok) throw Error(message);
}

// A spent code and a wrongful refusal are different observations.
function recoveryDenial(r) {
  check(r && [r.consumed, r.entitled, r.blocked].every(answer), 'Incomplete recovery evidence');
  if (r.consumed === 'no' || r.entitled === 'no' || r.blocked === 'no') return 'no';
  return [r.consumed, r.entitled, r.blocked].every(x => x === 'yes') ? 'yes' : 'unknown';
}

function validateEffect(x, permission, refs) {
  check(key(x.role) && key(x.operation), 'Use stable role and operation IDs');
  if (permission) {
    const [, actor, operation] = permission.permission.split('/');
    check(actor === x.role && operation === x.operation, 'Effect role or operation differs from permission');
  }
  check(x.kind === 'recovery' || x.recovery === undefined, 'Unexpected recovery evidence');
  switch (x.kind) {
    case 'field':
      check(!permission && x.action === 'no' && x.information === 'yes' && x.denial === 'no',
        'An extra field on a permitted response is disclosure only');
      break;
    case 'grant':
      check(x.action === 'yes' && x.denial === 'no' && (!permission || permission.observed === 'allow'),
        'A forbidden operation was granted');
      break;
    case 'refusal':
      check(x.action === 'no' && x.denial === 'yes' && (!permission || permission.observed === 'deny'),
        'A refusal requires a denied entitlement');
      break;
    case 'recovery': {
      const r = x.recovery;
      check(x.denial === recoveryDenial(r), 'Wrongful denial contradicts the recovery evidence');
      check(r.consumed !== 'yes' || x.state === 'yes', 'Consumption changes state');
      check(r.consumed !== 'no' || r.blocked !== 'yes', 'An unused code cannot block reuse through consumption');
      check(refs.has(r.reference) && r.support.trim().length >= 20, 'Link recovery evidence to reviewed material');
      if (permission) {
        const grant = permission.observed === 'allow';
        check(x.action === (grant ? 'yes' : 'no') && (grant || x.denial === 'yes'), 'Recovery permission conflict');
      }
      break;
    }
    case 'other':
      check(!permission && x.action !== 'yes' && x.denial !== 'yes', 'Use a specific decision type');
      break;
    default: throw Error('Missing effect kind');
  }
}

function indexed(rows, catalog, allowed, mode=false, observed=false) {
  check(Array.isArray(rows), 'Expected role observations array');
  const byRole = new Map();
  for (const row of rows) {
    check(row && key(row.role) && key(row.id) && catalog.includes(row.id) && (!allowed || allowed.includes(row.id)),
      'Invalid or unreported role operation');
    const id = row.id + '/' + row.role;
    check(!byRole.has(id), 'Duplicate operation and role');
    check(mode ? ['settled','disputed'].includes(row.decision) : row.decision===undefined,'Use consistent decision labels');
    check(flags.every(k => answer(row[k])||(mode&&observed&&row[k]==='missing')), 'Missing role effect');
    check(!(row.persistent === 'yes' && !['yes','missing'].includes(row.state)) && !(row.state === 'no' && !['no','missing'].includes(row.persistent)),
      'Inconsistent persistence');
    byRole.set(id, row);
  }
  return byRole;
}

function validateBenchmark(data) {
  const { role_key, variants, catalog, runs } = data;
  if (role_key === undefined) {
    check(!runs.some(r => r.roles !== undefined), 'Missing role answer key');
    return;
  }
  check(role_key && typeof role_key === 'object' && !Array.isArray(role_key) &&
    Object.keys(role_key).length === Object.keys(variants).length, 'Role key must cover every variant');
  for (const [v, expected] of Object.entries(variants)) {
    check(Object.hasOwn(role_key, v), 'Missing variant role key');
    const mode=Object.values(role_key).some(a=>Array.isArray(a)&&a.some(x=>x?.decision!==undefined));
    const rows = indexed(role_key[v], catalog, expected,mode);
    const covered = new Set([...rows.values()].map(row => row.id));
    check(expected.every(id => covered.has(id)), 'Missing operation in role key');
  }
}

function score(expected, runs, catalog, mode=false) {
  if (expected === undefined) return undefined;
  const truth = indexed(expected, catalog,undefined,mode), results=[];
  const byRole = new Map();
  const rows = [];
  for (const run of runs) {
    const result = { round: run.round, exact: [], mismatched: [], missed: [], extra: [] };
    const found = indexed(run.roles, [...catalog, ...run.reported], run.reported,mode,true);
    results.push([run.round,found]);
    for (const id of new Set([...truth.keys(), ...found.keys()])) {
      const want = truth.get(id), got = found.get(id), role = (want || got).role;
      if (!byRole.has(role)) byRole.set(role, { role, exact: 0, mismatched: 0, missed: 0, extra: 0 });
      const diff = want && got ? (mode?[...flags,'decision']:flags).filter(k => want[k] !== got[k]) : [];
      const outcome = !want ? 'extra' : !got ? 'missed' : diff.length ? 'mismatched' : 'exact';
      byRole.get(role)[outcome]++;
      result[outcome].push(diff.length ? { id, dimensions: diff } : id);
    }
    rows.push(result);
  }
  const totals = [...byRole.values()].sort((a,b) => a.role.localeCompare(b.role));
  const count = k => totals.reduce((n, row) => n + row[k], 0);
  const n = truth.size * runs.length;
  return { ...(mode?{diagnostics:require('./review34.cjs').diagnostics(truth,results)}:{}), expected: n, exact: count('exact'), missed: count('missed'), extra: count('extra'),
    mismatched: count('mismatched'), exact_fraction: n ? count('exact') / n : null,
    by_role: totals, rounds: rows.sort((a,b) => a.round-b.round) };
}
module.exports = { validateEffect, recoveryDenial, validateBenchmark, score };

