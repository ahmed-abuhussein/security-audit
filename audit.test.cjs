const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const A=require('./audit.cjs'),{unit,sourceCheck,confirmed}=require('./fixtures.cjs'),policy=require('./policy.json');
const V=require('./assurance.cjs'),today=V.day(),future=new Date(Date.now()+30*86400000).toISOString().slice(0,10);
function governance(fp){return {quality:{version:'3.1',disputes:[],permissions:[],no_pairs:'Synthetic record without paired access surfaces'},version:3,as_of:today,owner:'owner',reviews:['coverage',fp].map(subject=>({subject,by:'reviewer',on:today,decision:'approved',proof:V.hash(subject),ref:'ref1'})),history:[{on:today,by:'owner',snapshot:V.hash('snapshot'),event:'opened'}],risks:[]}}
function verified(k){return {state:'verified',basis:'The local signed control record documents '+k,next:'maintain',owner:'team',reviewer:'reviewer',ref:'ref1',checked:today,expires:future,proof:V.hash(k)}}
function approve(a,d){d.author='writer';d.approval={fingerprint:d.fingerprint,source_ref:d.source_ref,by:'reviewer',decision:'approved',fixes:true,safe:true,compatible:true,regression:'passed',test_proof:V.hash('tests'),on:today,hash:A.patch(a,d,true).sha256}}

function bind(a){
 const g=a.m.assurance;g.receipts=[];
 function issue(subject,by,on,observation){
  const x={subject,by,on,ref:a.m.source_ref,reference:'Signed synthetic document page for '+subject,observation};
  g.receipts.push(x);return V.receipt(x);
 }
 for(const v of g.reviews)v.proof=issue('review/'+v.subject,v.by,v.on,'Independent review confirms the recorded outcome for '+v.subject);
 for(const [k,x] of Object.entries(a.w))if(['verified','not_applicable'].includes(x.state))x.proof=issue('web/'+k,x.reviewer,x.checked,x.basis);
 for(const x of a.r)if(x.status==='verified_fixed')x.evidence=issue('closure/'+x.fingerprint,x.verifier,x.verified_on,x.resolution);
 return a;
}

function sample(){
 const x=confirmed();x.baseline={'src/handler.c':V.hash('one\ntwo\nthree\n')};x.cwe='CWE-862';
 return bind({m:{assurance:governance(x.fingerprint),repo:'demo',run_id:'run-1',target:'/demo',source_ref:'ref1',profile:'standard',scope:'full',scope_paths:[],budget:null,spent:12,web:true,execution_policy:'sandboxed-source-and-local-only',companions:[],prior_runs:[],shared_file_owner:'parent',run_status:'complete'},
 t:{repo:'demo',source_ref:'ref1',assets:['demo'],roles:['user'],boundaries:['ownership'],controls:[],assumptions:[],accepted_risks:[],exclusions:[],history:['fixture']},
 w:Object.fromEntries(Object.keys(require('./web-controls.json')).map(k=>[k,verified(k)])),
 l:[unit({status:'candidate',agent_id:'hunter-1',reviewed_paths:['src/router.ts'],local_checks:[sourceCheck()],result_fingerprints:[x.fingerprint]})],
 r:[{fingerprint:x.fingerprint,owner:'team',status:'open',updated:today,due:future}],f:[x]});
}
function empty(){
 const a=sample();a.m.assurance.reviews.pop();a.f=[];a.r=[];a.l[0].status='covered';a.l[0].result_fingerprints=[];return bind(a);
}
function temporary(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'audit-fixture-'));t.after(()=>fs.rmSync(dir,{force:true,recursive:true}));return dir}
test('valid report and safe export',()=>{
 const a=sample();A.validate(a);assert.deepEqual(A.gate(a,policy),[]);
 const result=A.sarif(a);assert.equal(A.triage(result)[0].state,'unverified');assert(!JSON.stringify(result).includes('payloads'));
 result.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri='%2e%2e/private';
 assert.equal(A.triage(result)[0].file,null);
});
for(const [name,change] of Object.entries({cwe:a=>a.f[0].cwe='bad',tracker:a=>a.r=[],model:a=>a.t.source_ref='old',ledger:a=>a.l[0].result_fingerprints=['other'],web:a=>delete a.w.origin,budget:a=>a.m.budget=1,missing:a=>a.f=[],date:a=>a.r[0].updated='2025-02-29'})){
 test('rejects mismatched '+name,()=>{const a=sample();change(a);assert.throws(()=>A.validate(a))});
}
test('gate refuses unknown controls, partial scope and serious findings',()=>{
 const a=sample();a.m.profile='quick';a.w.origin.state='unknown';bind(a);a.f[0].severity.overall_severity='critical';a.f[0].severity.impact.score='critical';assert.equal(A.gate(a,policy).length,3);
});
test('omission alone cannot resolve a finding',()=>{
 const a=sample(),b=empty();assert.equal(A.compare(a,b).not_reconfirmed.length,1);
 b.r=[{...a.r[0],status:'verified_fixed',verified_ref:'ref1',verified_on:today,verifier:'reviewer',resolution:'Verified the ownership rule after the approved change',evidence:V.hash('record')}];
 bind(b);A.validate(b);assert.equal(A.compare(a,b).resolved.length,1);assert.equal(A.compare(b,a).recurring.length,1);
 b.r[0].verifier='team';assert.throws(()=>A.validate(b));
});
test('resume after interruption and reject overwrite',t=>{
 const a=sample();a.m.run_status='in_progress';const dir=path.join(temporary(t),'new');
 A.restore(a,dir);assert.deepEqual(A.load(dir),a);assert.throws(()=>A.restore(a,dir));assert(A.resume(a,'changed').replan);assert.throws(()=>A.sarif(a));
});
test('patch is review only and rejects traversal',t=>{
 const a=sample(),d={fingerprint:a.f[0].fingerprint,source_ref:'ref1',files:[{file:'src/handler.c',before:'one\ntwo\nthree\n',after:'one\nchanged\nthree\n'}]};
 approve(a,d);const diff=A.patch(a,d);assert.match(diff,/-two\n\+changed/);
 const cwd=temporary(t);fs.mkdirSync(path.join(cwd,'src'));fs.writeFileSync(path.join(cwd,'src/handler.c'),d.files[0].before);
 const result=require('node:child_process').spawnSync('git',['apply','--check','-'],{cwd,input:diff+'\n',encoding:'utf8'});
 if(!result.error)assert.equal(result.status,0,result.stderr);
 d.files[0].file='../outside';assert.throws(()=>A.patch(a,d));
});
test('Windows rejects junction ancestors, hard links and devices',{skip:process.platform!=='win32'},t=>{
 const read=require('./validate-findings.cjs').readFileWithinLimit;
 const dir=temporary(t),sub=path.join(dir,'real'),link=path.join(dir,'link');fs.mkdirSync(sub);fs.symlinkSync(sub,link,'junction');
 const p=path.join(sub,'ok.json');fs.writeFileSync(p,'[]');assert.equal(read(p),'[]');assert.throws(()=>read(path.join(link,'ok.json')));
 fs.linkSync(p,path.join(dir,'other.json'));assert.throws(()=>read(p));assert.throws(()=>read('NUL'));assert.throws(()=>read(p+':stream'));
});
module.exports={sample};

test('gate binds trusted CI revision and repository and refuses stale completion',t=>{
 const a=sample();a.l[0].unresolved=['pending'];assert.throws(()=>A.validate(a));
 a.l[0].unresolved=[];A.validate(a);
 const dir=temporary(t);
 for(const [key,name] of Object.entries({m:'run-metadata',l:'coverage-ledger',t:'threat-model',w:'web-review',r:'remediation',f:'findings'}))
  fs.writeFileSync(path.join(dir,name+'.json'),JSON.stringify(a[key]));
 const run=(ref)=>require('node:child_process').spawnSync(process.execPath,[path.join(__dirname,'audit.cjs'),'gate',dir],{env:{...process.env,EXPECTED_REF:ref,EXPECTED_REPO:'demo',REQUIRE_WEB:'true'},encoding:'utf8',windowsHide:true});
 const ok=run('ref1');assert.equal(ok.status,0,ok.stderr);assert.match(ok.stdout,/Policy passed/);
 const bad=run('old');assert.equal(bad.status,1);assert.match(bad.stderr,/revision differs/);
});
test('web template starts unknown and blocks release',()=>{
 const w=JSON.parse(require('node:child_process').execFileSync(process.execPath,[path.join(__dirname,'audit.cjs'),'web-template'],{windowsHide:true}));
 const a=empty();a.w=w;bind(a);A.validate(a);assert.equal(A.summary(a).web_follow_up.length,35);assert(A.gate(a,policy).length);
});



function draft(a){return {fingerprint:a.f[0].fingerprint,source_ref:'ref1',files:[{file:'src/handler.c',before:'one\ntwo\nthree\n',after:'one\nchanged\nthree\n'}]}}
for(const [label,change] of Object.entries({
 'unsupported claims':a=>Object.values(a.w).forEach(x=>x.basis='No evidence supplied'),
 'all controls excluded':a=>Object.values(a.w).forEach(x=>Object.assign(x,{state:'not_applicable',reason:'Documented service has no supporting functionality',approved_by:'owner'})),
 'zero calls':a=>a.m.spent=0,
 'identical reviewers':a=>a.m.assurance.reviews[0].by='hunter-1',
 'no proof':a=>delete a.w.origin.proof,
 'stale evidence reference':a=>a.w.origin.ref='other',
 'scope contradiction':a=>a.m.scope_paths=['tiny'],
 'misleading completed review':a=>a.m.assurance.reviews[0].decision='changes_requested'
}))test('reject '+label,()=>{const a=sample();change(a);assert.throws(()=>A.validate(a))});
test('deployment assumptions block release',()=>{const a=sample();a.t.assumptions=['Gateway policy missing'];assert(A.gate(a,policy).length)});
test('no secret title in SARIF or owner summary',()=>{const a=sample();a.f[0].title='TEST_ONLY_DO_NOT_SHARE';assert(!JSON.stringify(A.sarif(a)).includes(a.f[0].title));assert(!V.owner(a,policy).includes(a.f[0].title))});
for(const [label,change] of Object.entries({unrelated:d=>d.files[0].file='other.txt',baseline:d=>d.files[0].before='different\n',modified:d=>d.files[0].after='different\n',approval:d=>delete d.approval,independence:d=>d.approval.by=d.author,regression:d=>d.approval.regression='unrun'}))
 test('patch refuses '+label,()=>{const a=sample(),d=draft(a);approve(a,d);change(d);assert.throws(()=>A.patch(a,d))});
test('expiry blocks release and changes the summary',()=>{const a=sample();a.w.origin.checked='2020-01-01';bind(a);assert(A.gate(a,policy).length);assert.match(V.owner(a,policy),/Expired/)});
test('risk and deadline reminders',()=>{const a=sample();a.t.accepted_risks=['review'];a.m.assurance.risks=[{key:'review',owner:'team',reason:'Temporary exception for a documented migration window',accepted:'2019-01-01',expires:'2020-01-01'}];assert(A.gate(a,policy).length);assert(V.notices(a,policy).some(x=>x.kind==='risk'))});
test('required web protections can override exclusions',()=>{const a=sample();Object.assign(a.w.origin,{state:'not_applicable',reason:'This private product has no public network listener',approved_by:'owner'});assert(A.gate(a,{...policy,required_web:['origin']}).length)});



test('round 1 refuses older approvals after newer decisions',()=>{const a=sample();a.m.assurance.reviews.push({...a.m.assurance.reviews[0],on:'2020-01-01',proof:V.hash('old')});assert.throws(()=>A.validate(a),/dates/)});
test('round 1 refuses copied evidence receipts',()=>{const a=sample();a.w.origin.proof=a.w.firewall.proof;assert.throws(()=>A.validate(a),/Duplicate/)});
test('round 1 summary computes policy independently',()=>{const a=sample();a.t.assumptions=['Open assumption'];assert.match(V.owner(a,policy),/Hold release/)});


for(const [label,change] of Object.entries({subject:v=>v.fingerprint='other',ref:v=>v.source_ref='changed',author:v=>v.by='hunter-1',age:v=>v.on='2000-01-01',proof:v=>v.test_proof=sample().w.origin.proof}))
 test('round 2 reject wrong approval '+label,()=>{const a=sample(),d=draft(a);approve(a,d);change(d.approval);assert.throws(()=>A.patch(a,d))});
test('round 2 credential in evidence is rejected',()=>{const a=sample();a.w.origin.basis+=' password: dummy-string';assert.throws(()=>A.validate(a),/sensitive/)});
test('round 2 missing ticket returns actionable error',()=>{const a=sample();a.r=[];assert.match(V.owner(a,policy),/Hold release/)});
test('round 2 due on date and overdue next day',()=>{const a=sample();a.r[0].due=today;assert.equal(V.notices(a,policy,today)[0].expired,false);assert(V.notices(a,policy,future).find(x=>x.kind==='ticket').expired)});


test('round 3 corrupt receipt holds release',()=>{const a=sample();a.m.assurance.receipts[0].reference+=' changed';assert.throws(()=>A.validate(a));assert.match(V.owner(a,policy),/Hold release/);assert(!V.owner(a,policy).includes('Policy passed'))});
test('round 3 absent and unexpected web states fail closed',()=>{const a=sample();delete a.w.origin;a.w.secrets.state='pending';assert.throws(()=>A.gate(a,policy));assert.match(V.invalid(a),/origin — Unknown/);assert.match(V.invalid(a),/secrets — Unknown/)});
test('round 3 calendar deadlines and privacy',()=>{const a=sample();a.r[0].due=today;const cal=V.calendar(a,policy);assert(cal.includes('BEGIN:VALARM'));assert(!cal.includes(a.f[0].fingerprint));assert.match(V.owner(a,policy),/due today/);assert.deepEqual(A.gate(a,policy),[])});
test('round 3 oldest reminder first and stable ID',()=>{const a=sample();a.w.origin.checked='2019-02-01';bind(a);a.r[0].due='2018-02-01';const n=V.notices(a,policy);assert.equal(n[0].kind,'ticket');assert.equal(n[0].key,V.hash(a.f[0].fingerprint).slice(0,12));assert.match(V.owner(a,policy),/review now/)});
test('receipt observation cannot change after signoff',()=>{const a=sample();a.w.origin.basis+=' with a changed observation';assert.throws(()=>A.validate(a),/changed/)});


test('sensitive scanner claims stay private and hashes are stable',()=>{
 const a=sample(),s=A.sarif(a);s.runs[0].results[0].message.text='TEST_ONLY_DO_NOT_SHARE';
 const q=A.triage(s);assert(!JSON.stringify(q).includes('TEST_ONLY_DO_NOT_SHARE'));assert.equal(q[0].claim_hash,V.hash('TEST_ONLY_DO_NOT_SHARE'));
});
test('unapproved exclusion blocked even with a valid observation',()=>{const a=sample();a.w.domain.state='not_applicable';assert.throws(()=>A.validate(a),/exclusion/)});
test('invalid policy windows and past history order fail',()=>{const a=sample();assert.throws(()=>A.gate(a,{...policy,max_age_days:50000}));a.m.assurance.history.push({...a.m.assurance.history[0],on:'2000-01-01'});assert.throws(()=>A.validate(a),/History/)});
test('controls and corresponding validation keys match exactly',()=>{assert.deepEqual(Object.keys(require('./web-controls.json')).sort(),require('./web-review-schema.json').required.slice().sort())});
test('clean report receives release decision and invalid one cannot pass',()=>{const a=empty();assert.match(V.owner(a,policy),/Policy passed/);a.m.run_status='incomplete';a.m.incomplete_reason='missing evidence';assert.match(V.owner(a,policy),/Hold release/)});


const Q=require('./quality.cjs');
function dispute(a){
 const d={subject:a.f[0].fingerprint,ref:'ref1',reason:'Report evidence supports the policy discrepancy',counterpoint:'Initial reviewer disputed the recorded user impact',raised_by:'alice',opposed_by:'bob',decision:'open'};
 a.m.assurance.quality.disputes.push(d);return d;
}
test('3.1 preserves an open dispute and holds exports',()=>{const a=sample();dispute(a);assert(A.gate(a,policy).includes('unresolved reviewer disagreement'));assert.throws(()=>A.sarif(a));assert.throws(()=>A.patch(a,draft(a)));assert.match(V.owner(a,policy),/1 open/);assert.equal(Q.inspect(a).labels[0].level,'source observation')});
test('3.1 independent reviewer resolves dispute without deleting it',()=>{const a=sample(),d=dispute(a);Object.assign(d,{arbiter:'bob',decision:'confirmed',resolution:'Independent evidence supports this conclusion'});assert.throws(()=>A.validate(a));d.arbiter='reviewer';A.validate(a);assert.equal(Q.inspect(a).disputes,1);assert.equal(Q.inspect(a).labels[0].level,'demonstrated')});
test('3.1 incomplete approval history cannot omit disagreements',()=>{const a=sample();a.m.run_status='in_progress';a.m.assurance.reviews[1].decision='changes_requested';assert.throws(()=>A.validate(a),/disputed/)});
test('3.1 expected controls compared independently of sibling views',()=>{
 const a=sample(),q=a.m.assurance.quality;delete q.no_pairs;
 q.permissions=['details','print'].map(operation=>({operation,actor:'visitor',group:'read',expected:'deny',observed:'deny',basis:'Review of a documented permission example'}));
 assert.deepEqual(A.gate(a,policy),[]);q.permissions[1].observed='allow';assert.equal(Q.inspect(a).inconsistent.length,1);assert(A.gate(a,policy).length);
 q.permissions[0].observed='allow';assert.equal(Q.inspect(a).mismatches.length,2);assert(A.gate(a,policy).length);
 q.permissions[0].observed='unknown';assert.equal(Q.inspect(a).unknown.length,1);q.permissions.pop();assert(A.gate(a,policy).includes('permission evidence incomplete'));
});
test('3.1 missing permission mapping holds release',()=>{const a=empty();delete a.m.assurance.quality.no_pairs;assert(A.gate(a,policy).length)});
test('3.1 verified export roundtrip and no overwrite',t=>{const dir=temporary(t),p=path.join(dir,'summary.md'),body=V.owner(sample(),policy);Q.publish(p,body);assert.equal(Q.verify(fs.readFileSync(p,'utf8')),V.hash(body));assert.throws(()=>Q.publish(p,'new'));assert.equal(fs.readFileSync(p,'utf8'),body)});
test('3.1 rejects raw and encoded private fields before publishing',t=>{const p=path.join(temporary(t),'out');for(const v of ['password=demo123','token%3Ddemo123','TEST_ONLY_DO_NOT_SHARE','{"message":"password\\u003ddemo123"}'])assert.throws(()=>Q.publish(p,v));assert(!fs.existsSync(p))});
test('3.1 failed post-write verification leaves no usable output',t=>{const p=path.join(temporary(t),'out');t.mock.method(fs,'readSync',()=>0);assert.throws(()=>Q.publish(p,'hello'));assert.equal(fs.statSync(p).size,0)});
test('3.1 benchmark distinguishes consistency, misses and false positives',()=>{const x=structuredClone(require('./benchmark-fixture.json'));const s=Q.score(x);assert.equal(s[0].misses,1);assert.equal(s[0].agreement,1/3);assert.equal(s[1].false_alarms,1);assert.equal(s[1].recall,null);x.runs.pop();assert.throws(()=>Q.score(x))});
test('3.1 failed sessions are not clean scans',()=>{const x=structuredClone(require('./benchmark-fixture.json'));x.runs[0].complete=false;assert.throws(()=>Q.score(x))});


function pairedViews(){
 const a=empty(),q=a.m.assurance.quality;
 delete q.no_pairs;
 q.permissions=['detail','print'].map(operation=>({group:'note',actor:'staff-peer',operation,expected:'deny',observed:operation==='print'?'allow':'deny',basis:'Source reading for the same club and same note'}));
 return a;
}
test('policy mismatch remains a hold even with the same information available elsewhere',()=>{
 const a=pairedViews(),row=a.m.assurance.quality.permissions[1];
 assert.equal(Q.inspect(a).impacts[0].status,'unassessed');
 row.impact={status:'no_added_effect',comparison:'Staff can already read this same note through an authorized team view.'};
 assert(A.gate(a,policy).includes('permission policy mismatch'));
 assert.match(V.owner(a,policy),/No additional effect identified in scope/);
 assert(!V.owner(a,policy).includes(row.impact.comparison));
});
test('potential consequences are conditional and not promoted to demonstrated',()=>{
 const a=pairedViews(),row=a.m.assurance.quality.permissions[1];
 row.impact={status:'source_only',comparison:'Source indicates an extra operation without a runtime check.',potential:'A different user could see someone else’s private note.'};
 assert.throws(()=>A.validate(a),/condition/);
 row.impact.condition='Two non-staff members would have to belong to the same club.';
 A.validate(a);assert.equal(Q.inspect(a).impacts[0].potential_recorded,true);
 assert.match(V.owner(a,policy),/Indicated by source only/);
 row.impact.status='demonstrated';assert.throws(()=>A.validate(a),/execution result/);
});
test('demonstrated requires an approved result and refuses a disputed ticket',()=>{
 const a=sample(),q=a.m.assurance.quality;delete q.no_pairs;
 q.permissions=['write','edit'].map(operation=>({group:'records',actor:'other',operation,expected:'deny',observed:operation==='write'?'allow':'deny',basis:'The fixture shows a change to another record.'}));
 q.permissions[0].impact={status:'demonstrated',comparison:'The synthetic record changed without permission.',subject:a.f[0].fingerprint};
 A.validate(a);assert.match(V.owner(a,policy),/Demonstrated in ticket/);
 dispute(a);assert.throws(()=>A.validate(a),/undisputed/);
});
test('corrected permissions clear the mismatch and stale assessments are refused',()=>{
 const a=pairedViews(),row=a.m.assurance.quality.permissions[1];
 row.observed='deny';assert.deepEqual(A.gate(a,policy),[]);assert.deepEqual(Q.inspect(a).impacts,[]);
 row.impact={status:'no_added_effect',comparison:'This was the previous assessment only.'};
 assert.throws(()=>A.validate(a),/known policy mismatch/);
 row.observed='unknown';assert.throws(()=>A.validate(a),/known policy mismatch/);
});

const C32=require('./classification.cjs');
function q32(a=pairedViews()){
 const q=a.m.assurance.quality;
 q.version='3.2';
 q.effects=[{...(a.f.length?{subject:a.f[0].fingerprint}:{permission:'note/staff-peer/print'}),
 action:'yes',information:'no',state:a.f.length?'yes':'no',persistent:a.f.length?'unknown':'no',denial:'no',
 basis:'The documented reviewer compared the permitted view against the new grant.'}];
 return a;
}
test('3.2 separate extra action from extra information and demonstrated effects',()=>{
 const a=q32();A.validate(a);const v=Q.inspect(a).classification;
 assert.equal(v.permission_violations,1);assert.equal(v.demonstrated_findings,0);assert.equal(v.positive_by_dimension.action,1);assert.equal(v.positive_by_dimension.information,0);
 const owner=V.owner(a,policy);assert.match(owner,/extra operation is permitted/);assert.match(owner,/No additional information/);assert(!owner.includes('no added effect'));
});
test('3.2 opposite permission direction is a distinct denial',()=>{
 const a=q32(),q=a.m.assurance.quality;
 for(const x of q.permissions){x.expected='allow';x.observed=x.operation==='print'?'deny':'allow'}
 assert.throws(()=>A.validate(a),/direction/);Object.assign(q.effects[0],{action:'no',denial:'yes'});A.validate(a);assert.match(V.owner(a,policy),/authorized user loses access/);
});
for(const [name,change] of Object.entries({missing:q=>q.effects=[],duplicate:q=>q.effects.push(q.effects[0]),ambiguous:q=>q.effects[0].action='unknown',persistent:q=>q.effects[0].persistent='yes',unlinked:q=>q.effects[0].permission='bad',invented:q=>q.effects[0].information='guessed',legacy:q=>q.permissions[1].impact={status:'unassessed',comparison:'This is an old impact record.'}}))
 test('3.2 refuses '+name,()=>{const a=q32();change(a.m.assurance.quality);assert.throws(()=>A.validate(a))});
test('3.2 conditional risk needs a reviewed reference and stays separate',()=>{
 const a=q32(sample()),row=a.m.assurance.quality.effects[0];row.conditional={condition:'A further service must accept the changed record.',consequence:'The customer would see an incorrect account status.',support:'The fixture records a dependent service handoff.',reference:'missing'};assert.throws(()=>A.validate(a),/Conditional/);
 row.conditional.reference=a.l[0].reviewed_paths[0];A.validate(a);const x=Q.inspect(a).classification;assert.equal(x.conditional_risks,1);assert.equal(x.demonstrated_findings,1);assert.equal(x.positive_by_dimension.persistent,0);assert(!V.owner(a,policy).includes(row.conditional.support));
});
test('3.2 identifies classification, severity and CWE changes',()=>{
 const a=q32(sample()),b=structuredClone(a);b.f[0].severity.overall_severity='low';b.f[0].cwe='CWE-863';b.m.assurance.quality.effects[0].information='yes';A.validate(b);assert.deepEqual(C32.compare(a,b).changed[0].fields,['severity','cwe','classification']);assert.deepEqual(C32.compare(a,a).changed,[]);
});
test('3.2 benchmark reports rating changes separately from omissions',()=>{
 const b=structuredClone(require('./benchmark-fixture.json'));for(const x of b.runs)x.classifications=x.reported.map(id=>({id,severity:x.round===1?'high':'medium',cwe:'unclassified',...Object.fromEntries(C32.dimensions.map(k=>[k,'unknown']))}));
 assert(Q.score(b)[0].drift.changed.length);b.runs[0].classifications=[];assert.throws(()=>Q.score(b));
});
test('3.2 additional non-staff peer changes the disclosure result',()=>{
 const a=q32(),q=a.m.assurance.quality;
 q.permissions.push(...q.permissions.map(x=>({...x,actor:'member-peer'})));
 q.effects.push({...q.effects[0],permission:'note/member-peer/print',information:'yes'});A.validate(a);
 const z=Q.inspect(a).classification;assert.equal(z.positive_by_dimension.action,2);assert.equal(z.positive_by_dimension.information,1);
});
test('3.2 CLI summary consistency rejects altered conclusions',t=>{
 const a=q32(sample()),dir=temporary(t);
 for(const [key,name] of Object.entries({m:'run-metadata',l:'coverage-ledger',t:'threat-model',w:'web-review',r:'remediation',f:'findings'}))fs.writeFileSync(path.join(dir,name+'.json'),JSON.stringify(a[key]));
 const run=(...args)=>require('node:child_process').spawnSync(process.execPath,[path.join(__dirname,'audit.cjs'),...args],{encoding:'utf8',windowsHide:true});
 const out=path.join(dir,'SUMMARY.md');
 const made=run('summary',dir,'--out',out);assert.equal(made.status,0,made.stderr);
 assert.equal(run('check-summary',dir,out).status,0);
 fs.appendFileSync(out,'No added effect.');assert.equal(run('check-summary',dir,out).status,1);
});



function modern33(kind='field'){
 const a=q32(kind==='grant'?pairedViews():sample()),q=a.m.assurance.quality;
 q.version='3.3';
 const x=q.effects[0];
 Object.assign(x,{kind,role:'staff-peer',operation:'print'});
 if(kind==='field') Object.assign(x,{action:'no',information:'yes',operation:'settings',state:'no',persistent:'no'});
 if(kind==='recovery')Object.assign(x,{operation:'recover',action:'no',denial:'unknown',recovery:{consumed:'yes',blocked:'unknown',entitled:'yes',reference:a.l[0].reviewed_paths[0],support:'The receipt shows a change to the used status.'}});
 return {a,q,x};
}
test('3.3 restricted fields and distinct role identities',()=>{
 const {a,q,x}=modern33();A.validate(a);assert.match(V.owner(a,policy),/restricted field/);
 x.action='yes';assert.throws(()=>A.validate(a));x.action='no';
 q.effects.push({...x,role:'member'});A.validate(a);
 q.effects[1].role=x.role;assert.throws(()=>A.validate(a));
});
test('3.3 grants bind to the reviewed permission',()=>{
 const {a,x}=modern33('grant');A.validate(a);
 for(const k of ['role','operation','kind']){const old=x[k];x[k]='other';assert.throws(()=>A.validate(a));x[k]=old}
});
test('3.3 recovery requires evidence for wrongful denial',()=>{
 const {a,x}=modern33('recovery');A.validate(a);assert.match(V.owner(a,policy),/remains unproven/);
 x.denial='yes';assert.throws(()=>A.validate(a));x.recovery.blocked='yes';A.validate(a);
 x.state='unknown';assert.throws(()=>A.validate(a));x.state='yes';
 x.recovery.reference='absent';assert.throws(()=>A.validate(a));
});
test('3.3 every recovery evidence combination',()=>{
 const vals=['yes','no','unknown'];
 for(const consumed of vals)for(const entitled of vals)for(const blocked of vals){
 const v=[consumed,entitled,blocked];
 assert.equal(require('./roles.cjs').recoveryDenial({consumed,entitled,blocked}),v.includes('no')?'no':v.includes('unknown')?'unknown':'yes');
 }
});
test('3.3 roles catch swapped impacts even with perfect operation recall',()=>{
 const d=structuredClone(require('./role-benchmark.json'));
 const [before,after]=Q.score(d);assert.equal(before.recall,1);assert.equal(before.role_scores.exact_fraction,0.5);
 assert.equal(before.role_scores.mismatched,2);assert.equal(after.role_scores.exact_fraction,null);
 assert.equal(before.role_scores.by_role[0].exact,1);
 d.runs[0].roles[0].role='guest';const s=Q.score(d)[0].role_scores;assert.equal(s.extra,1);assert.equal(s.missed,1);
 d.runs[0].roles=[];assert.equal(Q.score(d)[0].role_scores.missed,2);
});
test('3.3 reject malformed role benchmarks',()=>{
 for(const mutate of [d=>delete d.role_key,d=>delete d.runs[1].roles,d=>d.role_key.before.pop()&&d.role_key.before.pop(),d=>d.runs[0].roles.push(d.runs[0].roles[0]),d=>d.runs[0].roles[0].persistent='yes',d=>d.runs[0].reported=[]]){
 const d=structuredClone(require('./role-benchmark.json'));mutate(d);assert.throws(()=>Q.score(d));
 }
});

function current34(kind='field'){
 const {a,q,x}=modern33(kind);
 q.version='3.4';Object.assign(x,{rule:'visibility',decision:'settled'});
 return {a,q,x,reference:a.l[0].reviewed_paths[0]};
}
test('3.4 counts use operation, rule and role rather than number of findings',()=>{
 const {a,q,x}=current34();q.effects.push({...x,role:'member'});
 A.validate(a);let c=Q.inspect(a).classification.counts;
 assert.deepEqual([c.operations,c.violations,c.role_groups,c.settled_rows],[1,1,2,2]);
 assert.match(V.owner(a,policy),/Settled operations 1 .*Policy violations 1 .*Role groups 2/);
 q.effects.push({...x,kind:'grant',action:'yes'});assert.throws(()=>A.validate(a));
 q.effects[2].rule='download';A.validate(a);assert.equal(Q.inspect(a).classification.counts.violations,2);
});
test('3.4 disputed decisions cannot inflate settled totals',()=>{
 const {a,x}=current34('grant');x.decision='disputed';assert.throws(()=>A.validate(a));
 x.reason='The policy text gives two different requirements.';A.validate(a);
 const z=Q.inspect(a);assert.equal(z.classification.counts.operations,0);assert.equal(z.classification.positive_by_dimension.action,0);
 assert(z.issues.includes('disputed effects'));assert.match(V.owner(a,policy),/Disputed rows 1/);
});
test('3.4 evidence label must agree with actual evidence',()=>{
 const {a,x}=current34('grant');x.evidence_level='demonstrated';assert.throws(()=>A.validate(a));
 x.evidence_level='source observation';A.validate(a);assert.equal(Q.inspect(a).classification.counts.demonstrated_rows,0);
});
test('3.4 wrongful denial needs request, guarantee and distinct support',()=>{
 const {a,x,reference}=current34();Object.assign(x,{kind:'refusal',information:'no',denial:'yes'});
 assert.throws(()=>A.validate(a));
 const p=x.entitlement={reference,requested:'yes',guaranteed:'yes',rule:'Every editor must be allowed to view the record.',observation:'The recorded editor request received no permission.'};
 A.validate(a);
 for(const [k,v] of Object.entries({requested:'no',guaranteed:'unknown',reference:'unseen',observation:p.rule})){
 const old=p[k];p[k]=v;assert.throws(()=>A.validate(a));p[k]=old;
 }
});
test('3.4 recovery cannot substitute consumption for entitlement evidence',()=>{
 const {a,x}=current34('recovery');A.validate(a);
 x.recovery.blocked='yes';x.denial='yes';assert.throws(()=>A.validate(a));
});
test('3.4 private exclusions require separate reviewed reasons',()=>{
 const {a,q,x,reference}=current34();
 q.excluded=[{role:'member',operation:'settings',rule:'visibility',reference,reason:'The written exception covers this specific role.'}];
 A.validate(a);assert.equal(Q.inspect(a).classification.counts.excluded_rows,1);
 assert(!V.owner(a,policy).includes('written exception'));q.excluded[0].role=x.role;assert.throws(()=>A.validate(a));
});
test('3.4 legacy records cannot silently discard decisions',()=>{
 const {a,q}=current34();q.version='3.3';assert.throws(()=>A.validate(a));
});
function bench34(){
 const d=structuredClone(require('./role-benchmark.json'));
 for(const x of [...d.role_key.before,...d.runs.flatMap(r=>r.roles)])x.decision='settled';
 return d;
}
test('3.4 role scoring distinguishes absent, unknown, missing, disputed and drift',()=>{
 const d=bench34(),first=d.runs[0].roles[0];
 first.decision='disputed';first.action='missing';first.information='unknown';d.runs[1].roles.pop();
 const [b,c]=Q.score(d),s=b.role_scores.diagnostics;
 assert.equal(s.missing,1);assert.equal(s.unknown,1);assert.equal(s.absent_rows,1);assert.equal(s.disputed_rows,1);
 assert.equal(s.completeness,14/20);assert.equal(s.asserted,13);assert.equal(s.matching,12);
 assert(s.changes.some(x=>x.fields.includes('decision')));assert.equal(c.role_scores.diagnostics.asserted_match,null);
});
test('3.4 a disputed yes differs from a settled yes even with identical effect flags',()=>{
 const d=bench34();d.runs[0].roles[0].decision='disputed';
 assert.deepEqual(Q.score(d)[0].role_scores.rounds[0].mismatched[0].dimensions,['decision']);
});
test('3.4 enforce consistent benchmark contracts and complete truth',()=>{
 for(const fn of [d=>delete d.role_key.before[0].decision,d=>d.role_key.before[0].action='missing',d=>delete d.runs[0].roles[0].decision,d=>d.runs[0].roles[0].decision='maybe']){
 const d=bench34();fn(d);assert.throws(()=>Q.score(d))}
});
test('3.4 public skill ships its declared version and reporting instructions',()=>{
 const read=f=>fs.readFileSync(path.join(__dirname,f),'utf8');
 assert.match(read('VERSION').trim(),/^3\.4\.0-beta\.\d+$/);
 assert.match(read('SKILL.md'),/V34\.md/);assert.match(read('V34.md'),/source observation/);
});

test('3.4 release adapter rejects nested outputs and uses the extracted version',()=>{
 const build=require('./adapter.cjs');assert.throws(()=>build(path.join(__dirname,'nested')),/sibling/);
 const parent=fs.mkdtempSync(path.join(os.tmpdir(),'release-'));
 try{
 const src=path.join(parent,'clean'),dest=path.join(parent,'wrapper');fs.mkdirSync(src);
 for(const f of ['adapter.cjs','VERSION','SKILL.md','V34.md'])fs.copyFileSync(path.join(__dirname,f),path.join(src,f));
 const make=require(path.join(src,'adapter.cjs'));make(dest);
 assert.equal(JSON.parse(fs.readFileSync(path.join(dest,'.claude-plugin/plugin.json'))).version,fs.readFileSync(path.join(src,'VERSION'),'utf8').trim());
 assert.deepEqual(fs.readFileSync(path.join(dest,'skills/security-audit/SKILL.md')),fs.readFileSync(path.join(src,'SKILL.md')));
 assert.throws(()=>make(dest));
 }finally{fs.rmSync(parent,{recursive:true,force:true})}
});

// Review follow-up. Sample keys are assembled at run time so that no scanner mistakes them for real ones.
const X=require('./sensitive.cjs'),R=require('./records.cjs');
const cli=(...args)=>require('node:child_process').spawnSync(process.execPath,[path.join(__dirname,'audit.cjs'),...args],{encoding:'utf8',windowsHide:true});
const store=(a,dir)=>{fs.mkdirSync(dir,{recursive:true});for(const [name,k] of Object.entries(R.files))if(k!=='w'||a.m.web)fs.writeFileSync(path.join(dir,name+'.json'),JSON.stringify(a[k]))};
test('every reporting command publishes through the command line',t=>{
 const dir=path.join(temporary(t),'run');store(sample(),dir);
 for(const cmd of ['calendar','reminders','quality','history','sarif','validate']){const r=cli(cmd,dir);assert.equal(r.status,0,cmd+' '+r.stderr);assert(r.stdout.trim().length>1,cmd)}
});
test('calendar passes the export check and has unique IDs',()=>{
 const a=sample(),cal=V.calendar(a,policy);Q.verify(cal);
 const ids=cal.match(/^UID:.*$/gm);assert(ids.length>1);assert.equal(new Set(ids).size,ids.length);
});
test('export check recognizes common key formats',()=>{
 const z=n=>'a1'.repeat(n);
 for(const s of ['sk_'+'live_'+z(12),'xox'+'b-'+z(12),'glp'+'at-'+z(10),'np'+'m_'+z(18),'gh'+'p_'+z(18),'sk'+'-proj-'+z(12),'AK'+'IA'+z(8),'postgres'+'://user:hunter2@localhost/db','Authorization: Basic '+'dXNlcjpwYXNz','Authorization: Bearer '+z(8),'password: swordfish is the one','token: '+z(6),'secret="abcd"','person@example.com'])
  assert.throws(()=>Q.verify(s),/sensitive/,s);
});
test('export check sees through escapes and stray percent signs',()=>{
 for(const s of ['{"pass\\u0077ord":"hunter2value"}','100% complete, see token%3Ddemo123','See pass\\u0077ord\\u003dhunter2','%ff token%3Ddemo123','\uFEFF{"pass\\u0077ord":"hunter2value"}'])assert.throws(()=>Q.verify(s),/sensitive/,s);
});
test('export check allows ordinary report language',()=>{
 for(const s of ['risk-assessment-for-login','task-management-service','disk-encryption-policy','Authorization: server side check for every read','The token: expired after ten minutes','password: [REDACTED]','{"recovery-token":{"state":"unknown"},"authorization":{"state":"gap"}}','100% of rows reviewed'])Q.verify(s);
});
test('export check stays fast on long unbroken text',()=>{
 for(const s of ['a'.repeat(1e6),'token'+' '.repeat(1e6)+'x','eyJ'.repeat(3e5),'://'.repeat(3e5),'a@'.repeat(3e5),'token '.repeat(1e5)]){const start=Date.now();try{Q.verify(s)}catch{}assert(Date.now()-start<5000,s.slice(0,8)+' took '+(Date.now()-start))}
});
test('patches may handle tokens but never contain literal ones',()=>{
 for(const s of ['const token = readToken()\n','password = body.password;\n','if (token === expected) go()\n','password: string;\n','token: `${value}`\n','const apiKey = process.env.API_KEY2;\n'])assert.equal(X.sensitiveSource(s),false,s);
 for(const s of ['const token = "abcd1234"\n',"password: 'hunter2'\n",'API_KEY=abc12345\n','password: hunter2\r\n','{"secret": "abcdefgh"}\n','key = "'+'sk_'+'live_'+'a1'.repeat(12)+'"\n'])assert.equal(X.sensitiveSource(s),true,s);
 const a=sample(),before='const token = readToken()\nuse(token)\n';a.f[0].baseline={'src/handler.c':V.hash(before)};
 const d={fingerprint:a.f[0].fingerprint,source_ref:'ref1',files:[{file:'src/handler.c',before,after:'const token = readToken()\ncheck(token)\nuse(token)\n'}]};
 approve(a,d);assert.match(A.patch(a,d),/\+check/);
});
test('nobody named on a check can approve the result',()=>{
 const a=sample();a.l[0].local_checks[0].agent_id='reviewer';assert.throws(()=>A.validate(a),/independent/);
 const b=sample();b.l[0].local_checks[0].agent_id='checker';A.validate(b);
 const d=draft(b);approve(b,d);d.approval.by='checker';assert.throws(()=>A.patch(b,d),/identity/);
 Object.assign(dispute(b),{arbiter:'checker',decision:'confirmed',resolution:'Independent evidence supports this conclusion'});assert.throws(()=>A.validate(b),/fresh final reviewer/);
});
test('nobody named on an archived check can approve the result',()=>{
 const a=sample(),old=sourceCheck('hunter-0');
 a.l[0].wave=2;a.l[0].attempts=[{wave:1,status:'covered',agent_id:'hunter-0',reviewed_paths:['src/router.ts'],local_checks:[old,{...old,agent_id:'reviewer'}],result_fingerprints:[],unresolved:[],reassignment_reason:'A second reading was needed.'}];
 assert.throws(()=>A.validate(a),/independent/);old.agent_id='hunter-0';a.l[0].attempts[0].local_checks.pop();A.validate(a);
});
test('reading source is never labelled demonstrated',()=>{
 const level=(version,method)=>{const {a,q}=version==='3.4'?current34():modern33();q.version=version;if(method)a.f[0].execution.method=method;else delete a.f[0].execution.method;A.validate(a);return Q.inspect(a).labels[0].level};
 assert.equal(level('3.4','local'),'demonstrated');assert.equal(level('3.4','source'),'independently reviewed');assert.equal(level('3.4'),'independently reviewed');
 assert.equal(level('3.3'),'demonstrated');assert.equal(level('3.3','source'),'independently reviewed');
 const a=sample();a.f[0].execution.method='guess';assert.throws(()=>A.validate(a));
});
test('agent count follows the people recorded',()=>{const a=sample();a.m.spent=2;A.validate(a);a.m.spent=1;assert.throws(()=>A.validate(a),/agent count/)});
test('init starts a valid run that cannot pass the gate',t=>{
 const dir=path.join(temporary(t),'new'),args=['init',dir,'--repo','demo','--ref','abc123','--target',path.resolve('/demo')];
 const r=cli(...args);assert.equal(r.status,0,r.stderr);
 const a=A.load(dir);assert.equal(a.m.assurance.quality.version,'3.4');assert.equal(Object.keys(a.w).length,35);assert(A.gate(a,policy).includes('unfinished run'));
 assert.equal(cli(...args).status,1);assert.equal(cli('init',dir+'2','--repo','demo').status,1);assert(!fs.existsSync(dir+'2'));
 assert.equal(cli('init',dir+'3',...args.slice(2),'--no-web').status,0);assert(!fs.existsSync(path.join(dir+'3','web-review.json')));
});
test('the example is complete, passes the gate and claims only a reading',t=>{
 const dir=path.join(temporary(t),'example'),r=cli('example',dir);assert.equal(r.status,0,r.stderr);
 const a=A.load(dir);assert.deepEqual(A.gate(a,policy),[]);assert.equal(Q.inspect(a).labels[0].level,'independently reviewed');Q.verify(V.owner(a,policy));
});
test('ledger IDs are generated, sorted and otherwise unchanged',()=>{
 const a=unit(),b=unit({canonical_refs:{...a.canonical_refs,surface:'src/a.ts#GET /'},surface:'Read route'});
 const out=R.ledgerIds([{...a,coverage_id:''},{...b,coverage_id:''}]);assert.deepEqual(out,[b,a]);
 assert.deepEqual(require('./validate-coverage-ledger.cjs').validateDocument(out),[]);assert.throws(()=>R.ledgerIds([{}]),/canonical_refs/);
});
test('ledger schema agrees with valid units and catches missing fields',()=>{
 const F=require('./validate-findings.cjs'),s=require('./coverage-ledger-schema.json');
 assert.deepEqual(F.collectSchemaErrors(s),[]);for(const l of [R.example().l,sample().l,[unit()]])assert.deepEqual(F.collect(l,s),[]);
 const check=require('./validate-coverage-ledger.cjs').validateDocument;
 for(const k of s.items.required){const u=unit();delete u[k];assert(F.collect([u],s).length,k);assert(check([u]).length,k)}
});
test('guides only refer to files that ship or that a run creates',()=>{
 const made=new Set(['REPORT.md','SUMMARY.md','policy.md','CHECKPOINT.json','DRAFT.json','DRAFT-LEDGER.json','RECEIPT.json','POLICY.json','INPUT.json','changes.json',...Object.keys(R.files).map(x=>x+'.json')]);
 for(const f of ['SKILL.md','README.md','OPERATIONS.md','REMEDIATION.md','WEB-PROTECTION.md','V3.md','V31.md','V32.md','V33.md','V34.md'])
  for(const [name] of fs.readFileSync(path.join(__dirname,f),'utf8').matchAll(/(?<![\w\/-])[A-Za-z0-9-]+\.(?:md|json|cjs)\b/g))
   assert(made.has(name)||fs.existsSync(path.join(__dirname,name)),f+' mentions '+name);
});
