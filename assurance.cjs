'use strict';
function verifyReceipts(a){
 const g=a.m.assurance,receipts=new Map();
 for(const x of g.receipts){
  requireThat(credible(x.observation)&&credible(x.reference)&&x.ref===a.m.source_ref&&id(x.by)&&date(x.on)&&x.on<=g.as_of,'Missing evidence detail');
  const key=receipt(x);
  requireThat(!receipts.has(key),'Duplicate evidence record');receipts.set(key,x);
 }
 function link(h,subject,by,on){
  const x=receipts.get(h);
  requireThat(x&&x.subject===subject&&x.by===by&&x.on===on,'Evidence receipt does not match review');
  receipts.delete(h);
 }
 for(const v of g.reviews)link(v.proof,'review/'+v.subject,v.by,v.on);
 for(const [k,x] of Object.entries(a.w))if(['verified','not_applicable'].includes(x.state)){
  requireThat(receipts.get(x.proof)?.observation===x.basis,'Web evidence changed');
  link(x.proof,'web/'+k,x.reviewer,x.checked);
 }
 for(const x of a.r)if(x.status==='verified_fixed')link(x.evidence,'closure/'+x.fingerprint,x.verifier,x.verified_on);
 requireThat(!receipts.size,'Unlinked review evidence');
}
function receipt(x){return hash(JSON.stringify([x.subject,x.by,x.on,x.ref,x.reference,x.observation]))}
module.exports.receipt=receipt;

'use strict';
const crypto=require('node:crypto');
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const day=()=>new Date().toISOString().slice(0,10);
function requireThat(ok,message){if(!ok)throw Error(message)}
const date=s=>typeof s==='string'&&/^\d{4}-\d\d-\d\d$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s;
const id=s=>typeof s==='string'&&/^[a-z][a-z0-9_-]{1,49}$/.test(s);
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const credible=s=>typeof s==='string'&&s.trim().length>=24&&new Set(s.toLowerCase().match(/[a-z0-9]+/g)||[]).size>=4&&!/\b(no evidence|unknown|tbd|placeholder|todo|not checked|not reviewed|not applicable|unverified|pending)\b/i.test(s);
const sensitive=s=>/TEST_ONLY_DO_NOT_SHARE|(?:api[_-]?key|password|secret|authorization|token)\s*["']?\s*[:=]\s*\S+|bearer\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY|(?:sk-|gh[pousr]_|AKIA|github_pat_|AIza)[\w-]{12,}|eyJ[\w-]+\.[\w-]+\.[\w-]+|[\w.+-]+@[\w.-]+\.\w+|https?:\/\/\S+[:?@]\S+/i.test(s);
function guard(x){
 if(typeof x==='string')requireThat(!sensitive(x)&&!/\b\d{3}-\d{2}-\d{4}\b|\+\d{10,15}\b/.test(x),'Remove sensitive values from evidence or metadata');
 else if(x&&typeof x==='object')for(const v of Object.values(x))guard(v);
}

function validate(a,today=day()){
 const {m,l,t,w,f,r}=a, g=m.assurance;
 guard([g,t,w,r]);
 requireThat(g&&g.version===3&&date(g.as_of)&&g.as_of<=today&&id(g.owner),'Missing v3 assurance or invalid date');
 requireThat(Array.isArray(g.reviews)&&Array.isArray(g.risks)&&Array.isArray(g.history),'Missing review history');
 const receipts=new Set(),last=new Map();
 function unique(h){requireThat(digest(h)&&!receipts.has(h),"Duplicate or invalid evidence receipt");receipts.add(h)}
 requireThat(g.history.every((x,i)=>!i||g.history[i-1].on<=x.on),'History dates out of sequence');
 requireThat(g.history.length||m.run_status!=="complete","Missing audit history");
 const reviewers=new Set(),decisions=new Set(),authors=new Set(l.flatMap(u=>[u.agent_id,...u.attempts.map(v=>v.agent_id)]));
 for(const v of g.reviews){
  requireThat(id(v.by)&&v.by!==g.owner&&!authors.has(v.by)&&date(v.on)&&v.on<=g.as_of&&v.ref===m.source_ref&&digest(v.proof)&&['approved','changes_requested'].includes(v.decision),'Invalid independent decision');
  requireThat(v.subject==='coverage'||f.some(x=>x.fingerprint===v.subject)&&v.subject!=='coverage','Unknown review subject');
  requireThat(!last.has(v.subject)||last.get(v.subject)<v.on,'Review dates must increase per subject');last.set(v.subject,v.on);unique(v.proof);
  reviewers.add(v.by);if(v.decision==='approved')decisions.add(v.subject);else decisions.delete(v.subject);
 }
 if(m.run_status==='complete'){
  requireThat(m.spent>=4+(m.profile==='quick'?1:2)+reviewers.size+Array.from(authors).filter(Boolean).length&&decisions.has('coverage')&&f.every(x=>x.fingerprint!=='coverage'&&decisions.has(x.fingerprint)),'Missing independent review or inconsistent agent count');
  requireThat(m.scope!=='full'||!m.scope_paths.length&&!m.base_ref,'Contradictory full scope');
 }
 const seen=new Set();
 for(const [k,row] of Object.entries(w)){
  if(!['verified','not_applicable'].includes(row.state))continue;
  requireThat(credible(row.basis)&&!seen.has(row.basis.trim().toLowerCase())&&id(row.owner)&&id(row.reviewer)&&row.reviewer!==row.owner&&reviewers.has(row.reviewer)&&row.ref===m.source_ref&&digest(row.proof)&&date(row.checked)&&row.checked<=g.as_of&&date(row.expires)&&row.checked<row.expires,'Invalid evidence for '+k);
  unique(row.proof);seen.add(row.basis.trim().toLowerCase());
  if(row.state==='not_applicable')requireThat(credible(row.reason)&&row.reason!==row.basis&&row.approved_by===g.owner,'Missing approved exclusion for '+k);
 }
 if(m.web&&m.run_status==='complete')requireThat(!Object.values(w).every(x=>x.state==='not_applicable'),'All web controls excluded');
 requireThat(t.accepted_risks.length===g.risks.length&&new Set(g.risks.map(x=>x.key)).size===g.risks.length,'Risk register mismatch');
 for(const x of g.risks)requireThat(id(x.key)&&t.accepted_risks.includes(x.key)&&id(x.owner)&&credible(x.reason)&&date(x.expires)&&date(x.accepted)&&x.accepted<=g.as_of&&x.expires>x.accepted,'Invalid risk');
 for(const x of g.history)requireThat(date(x.on)&&x.on<=g.as_of&&digest(x.snapshot)&&id(x.by)&&['opened','reviewed','reopened','closed','carried'].includes(x.event),'Invalid history');
 for(const x of r){
  requireThat(id(x.owner)&&x.updated<=g.as_of,'Invalid owner or update');
  if(x.status==='verified_fixed')unique(x.evidence);
  if(x.status==='verified_fixed')requireThat(id(x.verifier)&&reviewers.has(x.verifier)&&digest(x.evidence)&&credible(x.resolution),'Missing closure evidence');
  else requireThat(date(x.due),'Missing due date');
 }
 verifyReceipts(a);
}
function notices(a,p,today=day()){
 const g=a.m.assurance,days=s=>(Date.parse(s)-Date.parse(today))/86400000,result=[];
 function remind(kind,key,when){if(days(when)<=p.remind_days)result.push({kind,key,when,expired:days(when)<0})}
 for(const [key,x] of Object.entries(a.w))if(['verified','not_applicable'].includes(x.state)){
  const cap=new Date(Date.parse(x.checked)+p.max_age_days*86400000).toISOString().slice(0,10);
  remind('evidence',key,x.expires<cap?x.expires:cap);
 }
 for(const [i,x] of g.risks.entries())remind('risk',hash(x.key).slice(0,12),x.expires);
 for(const [i,x] of a.r.entries())if(x.status!=='verified_fixed')remind('ticket',hash(x.fingerprint).slice(0,12),x.due);
 remind('report',1,new Date(Date.parse(g.as_of)+p.max_age_days*86400000).toISOString().slice(0,10));
 return result.sort((x,y)=>x.when.localeCompare(y.when)||x.kind.localeCompare(y.kind));
}
function issues(a,p,today=day()){
 const out=[];
 if(a.t.assumptions.length)out.push('unresolved deployment assumptions');
 if(a.t.exclusions.length&&!p.allow_partial)out.push('excluded scope');
 if([...new Map(a.m.assurance.reviews.map(v=>[v.subject,v.decision])).values()].includes('changes_requested'))out.push('review changes outstanding');
 if(notices(a,p,today).some(x=>x.expired))out.push('expired evidence or overdue work');
 if(p.required_web.some(k=>a.w[k]?.state!=='verified'))out.push('required protections unverified');
 return out;
}
function approve(a,d,diff){
 const finding=a.f.find(x=>x.fingerprint===d.fingerprint),paths=new Set([...finding.trace,...finding.evidence].map(x=>x.file));
 for(const x of d.files)requireThat(paths.has(x.file)&&Object.hasOwn(finding.baseline||{},x.file)&&finding.baseline[x.file]===hash(x.before)&&!sensitive(x.before)&&!sensitive(x.after),'Unrelated changed or sensitive source');
 const v=d.approval,now=day();
 const authors=new Set(a.l.flatMap(u=>[u.agent_id,...u.attempts.map(t=>t.agent_id)]));
 const used=new Set([...a.m.assurance.reviews.map(x=>x.proof),...Object.values(a.w).map(x=>x.proof),...a.r.map(x=>x.evidence)]);
 requireThat(v&&v.fingerprint===d.fingerprint&&v.source_ref===d.source_ref&&!authors.has(v.by)&&!used.has(v.test_proof)&&date(v.on)&&Date.parse(now)-Date.parse(v.on)<=14*86400000,'Invalid patch review identity or expiry');

 requireThat(v&&id(d.author)&&id(v.by)&&v.by!==d.author&&v.by!==a.m.assurance.owner&&v.decision==='approved'&&v.fixes===true&&v.safe===true&&v.compatible===true&&v.regression==='passed'&&digest(v.test_proof)&&date(v.on)&&v.on>=a.m.assurance.as_of&&v.on<=now&&v.hash===hash(diff+'\n'),'Patch requires independent approval and passing regression evidence');
}
module.exports={validate,notices,issues,approve,hash,day,sensitive};

function owner(a,p){
 const now=day();
 let blocks;try{blocks=require("./audit.cjs").gate(a,p,now)}catch{return invalid(a)}
 const due=notices(a,p,now),rows=['# Website and application review', 'Review status — '+a.m.run_status.replace('_',' ')+' / '+(require('./audit.cjs').summary(a).partial?'partial scope':'recorded scope'),blocks.length?'**Hold release** — '+blocks.join(', '):'**Policy passed** for the recorded scope only.',
 'This checks supplied records. It cannot certify the site or the reviewer identities.',
 '## What needs attention'];
 const quality=require('./quality.cjs').inspect(a);
 rows.push('Reviewer disagreements — '+quality.disputes+' recorded, '+quality.open+' open. See the private register for reasons.',
 'Permission checks — '+quality.mismatches.length+' mismatches, '+quality.unknown.length+' incomplete, '+quality.inconsistent.length+' inconsistent groups.');
 if(quality.classification)rows.push(require("./classification.cjs").render(quality.classification));
 else if(quality.impacts.length){
  rows.push('## Policy violations and consequences',
   '| Permission | Expected | Observed | Additional effect | Conditional risk |',
   '|---|---|---|---|---|');
  for(const x of quality.impacts){
   const effect={unassessed:'Not assessed',no_added_effect:'No additional effect identified in scope',source_only:'Indicated by source only',demonstrated:'Demonstrated in ticket '+x.ticket}[x.status];
   rows.push('| '+x.permission+' | '+x.expected+' | '+x.observed+' | '+effect+' | '+(x.potential_recorded?'See private report':'None recorded')+' |');
  }
  rows.push('Policy mismatches still require correction. Conditional risks do not count as demonstrated harm.');
 }
 for(const item of quality.labels)rows.push('- '+item.id+' / '+item.verdict+' / '+item.level);

 if(!a.f.length&&!quality.impacts.length)rows.push('No findings recorded. Check the scope and exclusions before relying on this result.');
 const critical=a.f.filter(x=>x.verdict==='confirmed').sort((x,y)=>['critical','high','medium','low','informational'].indexOf(x.severity.overall_severity)-['critical','high','medium','low','informational'].indexOf(y.severity.overall_severity));
 for(const x of critical){
  const ticket=a.r.findIndex(y=>y.fingerprint===x.fingerprint);
  rows.push('- '+x.severity.overall_severity+' priority, ticket '+hash(x.fingerprint).slice(0,12)+' due '+a.r[ticket].due+'. The assigned owner should review the private impact description, fix the cause and obtain an independent regression check.');
 }
 if(a.t.assumptions.length)rows.push('- Hosting owner must confirm '+a.t.assumptions.length+' assumptions before relying on deployment protections.');
 if(a.f.some(x=>x.verdict==='needs_validation'))rows.push('- The review team needs further evidence. See NEEDS-VALIDATION.md.');
 if(a.m.web){
  rows.push('## Protection checklist','| Area | Status | Owner action |','|---|---|---|');
  for(const [k,description] of Object.entries(require('./web-controls.json'))){
   const x=a.w[k],expired=due.some(d=>d.kind==='evidence'&&d.key===k&&d.expired);
   rows.push('| '+k.replaceAll('-',' ')+' | '+(expired?'Expired':({verified:'Verified',not_applicable:'Excluded',gap:'Action needed',unknown:'Unknown'})[x.state])+' | '+(x.state==='not_applicable'&&!expired?'See approved exclusion':description)+' |');
  }
 }
 rows.push('## Reminders',...due.map(x=>'- '+x.kind+' '+x.key+' due '+x.when+(x.expired?' — review now':x.when===now?' — due today':'')));
 if(!due.length)rows.push('No upcoming deadlines within the configured window.');
 rows.push('For names, potential consequences, evidence and the three next actions see the private REPORT.md. A missing result does not close a ticket.');
 return rows.join('\n');
}
module.exports.owner=owner;

module.exports.receipt=receipt;

function invalid(a){
 const rows=['# Security review','**Hold release** — records invalid or missing. Check evidence, control status and owner assignments.'];
 if(a?.m?.web)for(const k of Object.keys(require('./web-controls.json')))if(!['verified','not_applicable','unknown','gap'].includes(a.w?.[k]?.state))rows.push('- '+k+' — Unknown');
 return rows.join('\n');
}
function calendar(a,p){
 const now=day(),lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Security Review//Reminders//EN'];
 const dates=notices(a,{...p,remind_days:Infinity},now);
 for(const x of dates){
  const when=x.expired?now:x.when;
  lines.push('BEGIN:VEVENT','UID:'+hash(JSON.stringify([a.m.repo,x.kind,x.key,x.when])).slice(0,32)+'@audit.local',
   'DTSTAMP:'+new Date().toISOString().replace(/[-:]/g,'').replace(/\.\d+Z/,'Z'),
   'DTSTART;VALUE=DATE:'+when.replaceAll('-',''),'SUMMARY:Review '+x.kind+' '+x.key+(x.expired?' overdue':''),
   'BEGIN:VALARM','TRIGGER:-P'+(x.expired?0:p.remind_days)+'D','ACTION:DISPLAY','DESCRIPTION:Review private security report','END:VALARM','END:VEVENT');
 }
 return lines.concat('END:VCALENDAR').join('\r\n')+'\r';
}
module.exports.invalid=invalid;
module.exports.calendar=calendar;

