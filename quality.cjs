'use strict';
const fs=require('node:fs');
const V=require('./assurance.cjs');
function check(ok,msg){if(!ok)throw Error(msg)}
const key=x=>typeof x==='string'&&/^[a-z][a-z0-9_-]{1,63}$/.test(x);
const details=x=>typeof x==='string'&&x.trim().length>=20&&!V.sensitive(x);
const levels=['source observation','independently reviewed','demonstrated'];
function inspect(a){
 const g=a.m.assurance,q=g.quality;
 check(q&&['3.1','3.2','3.3','3.4'].includes(q.version),'Missing quality register');
 const byId=new Map(a.f.map(f=>[f.fingerprint,f])),issues=[],seen=new Set(),labels=[];
 const authors=new Set([g.owner,...a.l.flatMap(x=>[x.agent_id,...x.attempts.map(t=>t.agent_id)])]);
 for(const d of q.disputes){
  const f=byId.get(d.subject);
  check(f&&!seen.has(d.subject)&&d.ref===a.m.source_ref&&details(d.reason)&&details(d.counterpoint)&&d.reason!==d.counterpoint&&key(d.raised_by)&&key(d.opposed_by)&&d.raised_by!==d.opposed_by,'Invalid or duplicate dispute');
  seen.add(d.subject);
  if(d.decision==='open'){
   check(!d.arbiter&&!d.resolution,'Open dispute cannot claim a decision');
   continue;
  }
  check(d.decision===f.verdict&&details(d.resolution)&&key(d.arbiter)&&![d.raised_by,d.opposed_by].includes(d.arbiter)&&!authors.has(d.arbiter)&&g.reviews.some(r=>r.subject===d.subject&&r.by===d.arbiter&&r.decision==='approved')&&g.reviews.filter(r=>r.subject===d.subject).at(-1)?.by===d.arbiter,'Dispute needs a fresh final reviewer');
 }
 for(const r of g.reviews)if(r.subject!=='coverage'&&r.decision==='changes_requested')check(seen.has(r.subject),'Missing disputed finding');
 const open=q.disputes.filter(d=>d.decision==='open').length;
 if(open)issues.push('unresolved reviewer disagreement');
 for(const f of a.f){
  const accepted=g.reviews.filter(v=>v.subject===f.fingerprint).at(-1)?.decision==='approved'&&!q.disputes.some(d=>d.subject===f.fingerprint&&d.decision==='open');
  labels.push({id:V.hash(f.fingerprint).slice(0,12),verdict:f.verdict,level:levels[accepted?(f.verdict==='confirmed'&&f.execution?2:1):0]});
 }
 const impacts=[],groups=new Map(),mismatches=[],unknown=[],inconsistent=[];
 for(const row of q.permissions){
  check([row.group,row.actor,row.operation].every(key)&&details(row.basis)&&['allow','deny'].includes(row.expected)&&['allow','deny','unknown'].includes(row.observed),'Invalid permission row');
  const k=row.group+'/'+row.actor;
  if(!groups.has(k))groups.set(k,new Map());
  const ops=groups.get(k);
  check(!ops.has(row.operation),'Duplicate operation');
  ops.set(row.operation,row);
  if(q.version!=='3.1')check(row.impact===undefined,'Use effects instead of legacy impact');
  const mismatch=row.observed!=='unknown'&&row.observed!==row.expected;
  if(row.impact!==undefined)check(mismatch,'Only a known policy mismatch can carry an impact assessment');
  if(mismatch){
   // Old v3.1 reports remain readable. No assessment never implies no harm.
   const data=row.impact||{status:'unassessed'};
   if(row.impact){
    check(details(data.comparison)&&['unassessed','no_added_effect','source_only','demonstrated'].includes(data.status),'Invalid impact comparison');
    if(data.condition!==undefined||data.potential!==undefined)
     check(details(data.condition)&&details(data.potential)&&data.potential!==data.condition,'Potential impact requires its own condition');
   }
   const demonstrated=data.status==='demonstrated';
   const record=byId.get(data.subject);
   if(demonstrated){
    check(record?.verdict==='confirmed'&&details(record.execution?.observed_result)&&
     g.reviews.filter(v=>v.subject===data.subject).at(-1)?.decision==='approved'&&
     !q.disputes.some(d=>d.subject===data.subject&&d.decision==='open'),
     'Demonstrated impact requires an independently approved undisputed execution result');
   }else check(data.subject===undefined,'Only demonstrated impact may claim an execution record');
   impacts.push({permission:k+'/'+row.operation,expected:row.expected,observed:row.observed,
    status:data.status,potential_recorded:!!data.potential,
    ...(demonstrated?{ticket:V.hash(data.subject).slice(0,12)}:{})});
  }
  if(row.observed==='unknown')unknown.push(k+'/'+row.operation);
  else if(row.observed!==row.expected)mismatches.push(k+'/'+row.operation);
 }
 for(const [k,ops] of groups){
  const rows=[...ops.values()];
  check(new Set(rows.map(x=>x.expected)).size===1,'Conflicting expected rules in equivalence group');
  if(rows.length<2)unknown.push(k+'/missing-peer');
  if(new Set(rows.map(x=>x.observed).filter(x=>x!=='unknown')).size>1)inconsistent.push(k);
 }
 if(a.m.web&&!groups.size&&!details(q.no_pairs))issues.push('permission mapping missing');
 if(groups.size)check(!q.no_pairs,'Cannot exclude a mapped group');
 if(mismatches.length||inconsistent.length)issues.push('permission policy mismatch');
 if(unknown.length)issues.push('permission evidence incomplete');
 if(q.version!=='3.4')check(!q.excluded&&!q.effects?.some(x=>['rule','decision','reason','evidence_level','entitlement'].some(k=>Object.hasOwn(x,k))),'Use 3.4 for decisions');
 const classification=require("./classification.cjs").assess(a,impacts,labels);
 if(classification?.counts?.disputed_rows)issues.push('disputed effects');
 return {classification,issues,labels,impacts,disputes:q.disputes.length,open,mismatches,unknown,inconsistent};
}
function score({catalog,variants,runs,role_key}){
 const valid=xs=>Array.isArray(xs)&&xs.every(key)&&new Set(xs).size===xs.length;
 check(valid(catalog)&&catalog.length&&variants&&Object.keys(variants).length>=2&&Array.isArray(runs)&&runs.length,'Invalid benchmark');
 for(const [name,expected] of Object.entries(variants))check(key(name)&&valid(expected)&&expected.every(x=>catalog.includes(x)),'Invalid answer key');
 check(Object.values(variants).some(x=>!x.length)&&Object.values(variants).some(x=>x.length),'Need affected and corrected controls');
 const groups=new Map(),tools=new Set();
 for(const r of runs){
  check(key(r.tool)&&Object.hasOwn(variants,r.variant)&&Number.isSafeInteger(r.round)&&r.round>0&&valid(r.reported)&&r.complete===true,'Incomplete or invalid benchmark result');
  tools.add(r.tool);
  const k=r.tool+'/'+r.variant;
  if(!groups.has(k))groups.set(k,[]);
  const expected=variants[r.variant],actual=r.reported;
  groups.get(k).push({round:r.round,hits:expected.filter(x=>actual.includes(x)),misses:expected.filter(x=>!actual.includes(x)),false_alarms:actual.filter(x=>!expected.includes(x))});
 }
 const roles=require('./roles.cjs');
 roles.validateBenchmark({catalog,variants,runs,role_key});
 const result=[];
 const n=runs.length/(tools.size*Object.keys(variants).length);
 for(const tool of tools)for(const variant of Object.keys(variants)){
  const rows=groups.get(tool+'/'+variant)?.sort((a,b)=>a.round-b.round);
  check(n>=2&&rows?.length===n&&rows.every((r,i)=>r.round===i+1),'Unbalanced or duplicate rounds');
  const sets=rows.map(x=>[...x.hits,...x.false_alarms].sort().join(','));
  let pairs=0,same=0;
  sets.forEach((s,i)=>sets.slice(i+1).forEach(t=>{pairs++;if(s===t)same++}));
  const hits=rows.flatMap(x=>x.hits).length,misses=rows.flatMap(x=>x.misses).length,false_alarms=rows.flatMap(x=>x.false_alarms).length;
  const drift=require("./classification.cjs").benchmark(runs.filter(r=>r.tool===tool&&r.variant===variant));
  const role_scores=roles.score(role_key?.[variant],runs.filter(r=>r.tool===tool&&r.variant===variant),catalog,role_key&&Object.values(role_key).some(a=>a.some(x=>x.decision!==undefined)));
  result.push({tool,variant,role_scores,drift,hits,misses,false_alarms,recall:hits+misses?hits/(hits+misses):null,identical_pairs:same,pairs,agreement:same/pairs,rows});
 }
 return result;
}
function verify(text){
 const structurallySafe=text.replace(/"(?:authorization|recovery-token)"\s*:\s*\{/g,'"control": {');
 const probes=[structurallySafe,structurallySafe.normalize('NFKC').replace(/[\u200B-\u200F\uFEFF]/g,'')];
 try{probes.push(decodeURIComponent(probes[1]))}catch{}
 try{const parsed=JSON.parse(text);const walk=x=>{if(typeof x==='string')probes.push(x);else if(x&&typeof x==='object')for(const [k,v] of Object.entries(x)){probes.push(k);walk(v)}};walk(parsed)}catch{}
 check(!probes.some(s=>V.sensitive(s)||/-----BEGIN [^-]*PRIVATE KEY|(?:secret|token|password|api[-_]?key)\s*["']?\s*[:=]\s*["']?[^\s]{4,}/i.test(s)),'Export blocked by sensitive data check');
 return V.hash(text);
}
function publish(dest,body){
 const hash=verify(body);
 if(!dest)return process.stdout.write(body);
 const fd=fs.openSync(dest,'wx+',0o600);
 try{
  const data=Buffer.from(body);
  fs.writeFileSync(fd,data);fs.fsyncSync(fd);
  const back=Buffer.alloc(data.length);
  check(fs.readSync(fd,back,0,back.length,0)===data.length&&fs.fstatSync(fd).size===data.length&&verify(back.toString('utf8'))===hash,'Export verification failed');
 }catch(e){fs.ftruncateSync(fd,0);throw e}finally{fs.closeSync(fd)}
}
module.exports={inspect,score,verify,publish};

