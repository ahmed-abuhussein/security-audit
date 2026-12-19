'use strict';
// Offline report processing only. Never load code or follow URLs from a report.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const F=require('./validate-findings.cjs'),L=require('./validate-coverage-ledger.cjs');
const Q=require('./quality.cjs');
const V=require('./assurance.cjs'),R=require('./records.cjs');
const levels=['informational','low','medium','high','critical'];
function check(ok,msg){if(!ok)throw Error(msg)}
function read(file,ledger=false){
 const data=(ledger?L:F).readFileWithinLimit(file);
 (ledger?L.preflightJsonText:F.enforceJsonTextLimits)(data);
 try{return JSON.parse(data)}catch{throw Error('Invalid JSON')}
}
function schema(x,name){
 const s=require('./'+name+'-schema.json');
 const errors=F.collectSchemaErrors(s).concat(F.collect(x,s));
 check(!errors.length,name+' schema error near '+(errors[0]||'').split(':')[0].replace(/[^a-zA-Z0-9$.[\]_-]/g,'').slice(0,100));
 return x;
}
function date(d){return /^\d{4}-\d\d-\d\d$/.test(d)&&Number.isFinite(Date.parse(d))&&new Date(d).toISOString().slice(0,10)===d}
function validate({m,l,f,t,w,r},now=V.day()){
 schema(m,'run-metadata');schema(t,'threat-model');schema(r,'remediation');
 check(!L.validateDocument(l).length,'Invalid ledger. Run validate-coverage-ledger.cjs for details');
 check(!F.validateDocument(f,require('./report-schema.json')).length,'Invalid findings. Run validate-findings.cjs for details');
 check(m.repo===t.repo&&m.source_ref===t.source_ref,'Threat model revision mismatch');
 check(m.budget===null||m.spent<=m.budget,'Budget exceeded');
 check(m.scope!=='diff'||m.base_ref&&m.base_ref!==m.source_ref,'Missing or identical diff base');
 check(m.scope!=='paths'||m.scope_paths.length,'Missing path scope');
 check(m.run_status!=='incomplete'||m.incomplete_reason,'Missing reason');
 if(m.web)schema(w,'web-review');
 else check(Object.keys(w).length===0,'Unexpected web review');
 const ids=new Set(l.flatMap(u=>u.result_fingerprints)),records=new Map(f.map(x=>[x.fingerprint,x]));
 for(const x of f)check(ids.has(x.fingerprint),'Unlinked record');
 if(m.run_status==='complete'){
  check(!m.incomplete_reason&&l.some(u=>['covered','candidate'].includes(u.status)),'No completed review or stale incomplete reason');
  check(!l.some(u=>['planned','in_progress'].includes(u.status)||u.status==='candidate'&&u.unresolved.length),'Unfinished ledger');
  for(const id of ids)check(records.has(id),'Missing final record');
 }
 V.validate({m,l,f,t,w,r},now);Q.inspect({m,l,f,t,w,r});
 const tracked=new Set();
 for(const x of r){
  check(!tracked.has(x.fingerprint)&&date(x.updated),'Duplicate tracker or bad date');tracked.add(x.fingerprint);
  
  if(x.status==='verified_fixed'){
   check(!records.has(x.fingerprint)&&x.verified_ref===m.source_ref&&x.verifier&&x.verifier!==x.owner&&x.resolution&&x.evidence&&date(x.verified_on)&&x.updated>=x.verified_on,'Fix requires independent dated evidence for this revision and no active confirmation');
  }else check(!x.verified_on&&!x.verified_ref,'Stale verification');
 }
 for(const x of f)if(x.verdict==='confirmed')check(tracked.has(x.fingerprint),'Missing remediation owner');
}
function load(dir){
 const get=n=>read(path.join(dir,n+'.json'),n==='coverage-ledger');
 const m=get('run-metadata'),a={m,l:get('coverage-ledger'),f:get('findings'),t:get('threat-model'),r:get('remediation'),w:m.web?get('web-review'):{}};
 validate(a);return a;
}
function summary({m,l,f,w,r}){
 const active=f.filter(x=>x.verdict==='confirmed');
 return {status:m.run_status,partial:m.run_status!=='complete'||m.profile==='quick'||m.scope!=='full'||l.some(x=>!['covered','candidate','not_applicable'].includes(x.status)),
 levels:Object.fromEntries(levels.map(k=>[k,active.filter(x=>x.severity.overall_severity===k).length])),
 pending:f.filter(x=>x.verdict==='needs_validation').length,
 web_follow_up:Object.keys(w).filter(k=>['gap','unknown'].includes(w[k].state)),
 open_tracker:r.filter(x=>x.status!=='verified_fixed').length};
}
function gate(a,p,now=V.day()){
 schema(p,'policy');validate(a,now);check(p.max_age_days<=3650&&p.remind_days<=365,'Invalid policy window');const s=summary(a),issues=V.issues(a,p,now).concat(Q.inspect(a).issues);
 if(s.status!=='complete')issues.push('unfinished run');
 if(s.partial&&!p.allow_partial)issues.push('partial coverage');
 if(s.pending&&p.fail_on_pending)issues.push('pending validation');
 if(Object.values(a.w).some(x=>x.state==='gap'||p.fail_on_unknown_web&&x.state==='unknown'))issues.push('web controls require review');
 if(a.f.some(x=>x.verdict==='confirmed'&&levels.indexOf(x.severity.overall_severity)>=levels.indexOf(p.fail_at)))issues.push('severity threshold');
 if(p.require_cwe&&a.f.some(x=>x.verdict==='confirmed'&&!x.cwe))issues.push('missing classification');
 if(a.r.some(x=>x.status!=='verified_fixed'&&!a.f.some(y=>y.fingerprint===x.fingerprint&&y.verdict==='confirmed')))issues.push('prior issue still open');
 return issues;
}
function sarif(a){
 check(!Q.inspect(a).open,'Resolve disputes before export');
 check(a.m.run_status==='complete','Finish review before export');
 const rules=new Map(),results=[];
 for(const x of a.f.filter(x=>x.verdict==='confirmed')){
  const id=x.cwe||'audit-review',s=x.severity.overall_severity,e=x.trace.at(-1);
  check(!V.sensitive(e.file),'Sensitive source path cannot be exported');
  rules.set(id,{id,shortDescription:{text:'Reviewed security finding '+id},properties:{tags:['security',...(x.cwe?[x.cwe]:[])]}});
  results.push({ruleId:id,level:['critical','high'].includes(s)?'error':s==='medium'?'warning':'note',
   message:{text:'Reviewed '+s+' finding. See the private report.'},properties:{severity:s},
   partialFingerprints:{'auditFingerprint/v1':crypto.createHash('sha256').update(x.fingerprint).digest('hex')},
   locations:[{physicalLocation:{artifactLocation:{uri:e.file.split('/').map(encodeURIComponent).join('/')},region:{startLine:e.line}}}]});
 }
 return {version:'2.1.0',runs:[{tool:{driver:{name:'security-audit',rules:[...rules.values()]}},results}]};
}
function triage(data){
 check(data?.version==='2.1.0'&&Array.isArray(data.runs),'Expected SARIF 2.1.0');
 const queue=[];
 for(const run of data.runs){
  check(Array.isArray(run?.results),'Missing results');
  for(const x of run.results){
   check(queue.length<1000&&typeof x?.message?.text==='string','Expected up to 1000 text results');
   const loc=x.locations?.[0]?.physicalLocation,uri=loc?.artifactLocation?.uri;
   let file=null;try{if(typeof uri==='string')file=decodeURIComponent(uri)}catch{}
   const line=loc?.region?.startLine;
   queue.push({item:queue.length+1,rule:typeof x.ruleId==='string'?V.hash(x.ruleId):null,
    file:F.isSafeRelativeSourcePath(file)&&!V.sensitive(file)?file:null,line:Number.isSafeInteger(line)&&line>0?line:null,
    claim_hash:V.hash(x.message.text),state:'unverified'});
  }
 }
 return queue;
}
function compare(a,b,history=[]){
 check([a,...history].every(x=>x.m.repo===b.m.repo),'Different repositories');
 const confirmed=x=>new Map(x.f.filter(z=>z.verdict==='confirmed').map(z=>[z.fingerprint,z]));
 const before=confirmed(a),after=confirmed(b),older=new Set(history.flatMap(x=>[...confirmed(x).keys()]));
 const out={new:[],recurring:[],unchanged:[],changed:[],resolved:[],not_reconfirmed:[]};
 for(const [id,x] of after){
  const prev=before.get(id);
  if(prev)out[prev.severity.overall_severity===x.severity.overall_severity&&prev.root_cause===x.root_cause?'unchanged':'changed'].push(id);
  else out[older.has(id)||a.r.some(y=>y.fingerprint===id&&y.status==='verified_fixed')?'recurring':'new'].push(id);
 }
 for(const id of before.keys())if(!after.has(id))out[b.m.run_status==='complete'&&b.r.some(y=>y.fingerprint===id&&y.status==='verified_fixed')?'resolved':'not_reconfirmed'].push(id);
 return out;
}
function resume(a,ref){
 check(ref&&a.m.run_status!=='complete','Provide current revision and unfinished run');
 const changed=ref!==a.m.source_ref||/dirty/i.test(ref);
 return {resume_from:a.m.run_id,replan:changed,spent:a.m.spent,remaining:a.m.budget===null?null:a.m.budget-a.m.spent,
 revisit:a.l.filter(u=>changed||!['covered','not_applicable','out_of_scope'].includes(u.status)).map(u=>u.coverage_id),
 reverify:a.f.map(x=>x.fingerprint)};
}
function restore(a,dir){
 validate(a);check(a.m.run_status!=='complete','Use an unfinished checkpoint');write(a,dir);
}
function write(a,dir){
 fs.mkdirSync(dir,{mode:0o700});
 for(const [name,key] of Object.entries(R.files)){
  if(key==='w'&&!a.m.web)continue;
  fs.writeFileSync(path.join(dir,name+'.json'),JSON.stringify(a[key]),{mode:0o600,flag:'wx'});
 }
}
function patch(a,d,preview=false){
 check(!a.m.assurance.quality.disputes.some(x=>x.subject===d.fingerprint&&x.decision==='open'),'Disputed fix blocked');
 validate(a);
 check(a.m.run_status==='complete'&&a.f.some(x=>x.verdict==='confirmed'&&x.fingerprint===d.fingerprint)&&d.source_ref===a.m.source_ref,'Need a confirmed finding and exact source revision');
 check(Array.isArray(d.files)&&d.files.length,'Missing changes');
 const seen=new Set(),lines=[];
 for(const {file,before,after} of d.files){
  check(F.isSafeRelativeSourcePath(file)&&/^[a-zA-Z0-9_./-]+$/.test(file)&&!file.split('/').some(x=>x.toLowerCase()==='.git')&&!seen.has(file.toLowerCase()),'Invalid or duplicate patch path');
  seen.add(file.toLowerCase());
  check([before,after].every(x=>typeof x==='string'&&x.endsWith('\n')&&!/[\r\0]/.test(x))&&before!==after,'Use changed LF text with final newline');
  const old=before.slice(0,-1).split('\n'),next=after.slice(0,-1).split('\n');
  let start=0,end=0;
  while(start<Math.min(old.length,next.length)&&old[start]===next[start])start++;
  while(end<Math.min(old.length,next.length)-start&&old.at(-1-end)===next.at(-1-end))end++;
  const left=Math.max(0,start-3),right=Math.max(0,end-3);
  lines.push('--- a/'+file,'+++ b/'+file,'@@ -'+(left+1)+','+(old.length-left-right)+' +'+(left+1)+','+(next.length-left-right)+' @@');
  for(let i=left;i<start;i++)lines.push(' '+old[i]);
  for(let i=start;i<old.length-end;i++)lines.push('-'+old[i]);
  for(let i=start;i<next.length-end;i++)lines.push('+'+next[i]);
  for(let i=old.length-end;i<old.length-right;i++)lines.push(' '+old[i]);
 }
 const diff=lines.join('\n');
 if(preview)return {sha256:V.hash(diff+'\n')};
 V.approve(a,d,diff);return diff;
}

function main([cmd,...args]){
 const oi=args.indexOf('--out');const dest=oi<0?null:args.splice(oi,2)[1];check(oi<0||dest,'Expected output file');
 const [dir,b,...rest]=args;let out;
 if(cmd==='preflight'){
  const keys=Object.keys(require('./web-controls.json')).sort();check(JSON.stringify(keys)===JSON.stringify(require('./web-review-schema.json').required.slice().sort()),'Web inventory mismatch');
  const test=read(path.join(__dirname,'policy.json'));schema(test,'policy');
  for(const key of ['run-metadata','threat-model','remediation','web-review','report','coverage-ledger'])check(!F.collectSchemaErrors(require('./'+key+'-schema.json')).length,'Invalid schema');
  if(dir){const tmp=path.join(dir,crypto.randomUUID()+'.json');fs.writeFileSync(tmp,'[]',{flag:'wx',mode:0o600});try{read(tmp);read(tmp,true)}finally{fs.unlinkSync(tmp)}}
  out={platform:process.platform,node:process.version,validators:'available',scratch_checked:!!dir,sandbox:'unverified — source review only until isolation is independently established'};
 }else if(cmd==='benchmark')out=Q.score(read(dir));
 else if(cmd==='verify-export')out={sha256:Q.verify(F.readFileWithinLimit(dir))};
 else if(cmd==='receipt')out={sha256:V.receipt(read(dir))};
 else if(cmd==='triage')out=triage(read(dir));
 else if(cmd==='web-template')out=R.webTemplate();
 else if(cmd==='ledger-ids')out=R.ledgerIds(read(dir,true));
 else if(cmd==='init'||cmd==='example'){
  check(dir&&!dir.startsWith('--')&&!dest,'Expected a new directory');
  const a=cmd==='init'?R.starter(args.slice(1)):R.example();validate(a);write(a,dir);
  out=cmd==='init'?'Started an unfinished run. Replace every placeholder using recorded evidence.':'Wrote a fictional completed run. Use it to learn the format and never as evidence.';
 }
 else {
  const a=cmd==='restore'?read(dir):load(dir);
  switch(cmd){
   case 'patch-hash':out=patch(a,read(b),true);break;
   case 'calendar':{const p=b?read(b):require('./policy.json');gate(a,p);out=V.calendar(a,p);break;}
   case 'reminders':{const p=b?read(b):require('./policy.json');gate(a,p);out=V.notices(a,p);break;}
   case 'classification-diff':out=require('./classification.cjs').compare(a,load(b));break;
   case 'quality':out=Q.inspect(a);break;
   case 'history':out=a.m.assurance.history.map(({on,event,snapshot})=>({on,event,snapshot}));break;
   case 'patch':out=patch(a,read(b));break;
   case 'checkpoint':{check(a.m.run_status!=='complete','Checkpoint only unfinished runs');const raw=JSON.stringify(a);F.enforceJsonTextLimits(raw);check(Buffer.byteLength(raw)<F.LIMITS.inputBytes,'Use separate run files for large checkpoints');out=a;break;}
   case 'restore':restore(a,b);out='Restored into new directory. Reconcile source and budget before continuing.';break;
   case 'validate':out={...summary(a),policy_blocks:gate(a,b?read(b):require('./policy.json'))};break;
   case 'resume':out=resume(a,b);break;
   case 'check-summary':{const p=rest[0]?read(rest[0]):require('./policy.json');const actual=F.readFileWithinLimit(b);check(actual.replace(/\r\n/g,'\n').trim()===V.owner(a,p).trim(),'Summary contradicts or differs from current records');out={consistent:true};break;}
   case 'summary':out=V.owner(a,b?read(b):require('./policy.json'));break;
   case 'compare':out=Object.fromEntries(Object.entries(compare(a,load(b),rest.map(load))).map(([key,ids])=>[key,ids.map(V.hash)]));break;
   case 'sarif':out=sarif(a);break;
   case 'gate':{
    if(process.env.EXPECTED_REF)check(a.m.source_ref===process.env.EXPECTED_REF,'Report revision differs from requested revision');
    if(process.env.EXPECTED_REPO)check(a.m.repo===process.env.EXPECTED_REPO,'Report belongs to another repository');
    if(process.env.REQUIRE_WEB==='true')check(a.m.web,'Web review required');
    const p=b?read(b):require('./policy.json'),issues=gate(a,p);
    out=V.owner(a,p)+'\n\n'+(issues.length?'Blocked by '+issues.join(', '):'Policy passed');
    if(issues.length)process.exitCode=2;break;
   }
   default:throw Error('Unknown command. See OPERATIONS.md');
  }
 }
 const body=(typeof out==='string'?out:JSON.stringify(out,null,cmd==='checkpoint'?0:2))+'\n';
 if(!['checkpoint','patch'].includes(cmd))return Q.publish(dest,body);
 if(dest)fs.writeFileSync(dest,body,{flag:'wx',mode:0o600});else process.stdout.write(body);
}
module.exports={patch,restore,validate,load,summary,gate,sarif,triage,compare,resume,main};
if(require.main===module)try{main(process.argv.slice(2))}catch(e){if(['summary','gate'].includes(process.argv[2]))console.log(V.invalid());console.error('Audit processing failed.',e.code||(/^[A-Za-z0-9 .(),$[\]_-]+$/.test(e.message)?e.message:'Check inputs and permissions'));process.exitCode=1}

