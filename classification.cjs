'use strict';
const {hash,sensitive}=require('./assurance.cjs');
const dimensions=['action','information','state','persistent','denial'];
const ratings=['critical','high','medium','low','informational','unrated'];
function requireValid(value,message){if(!value)throw Error(message)}
function evidence(s){
 return typeof s==='string'&&s.trim().length>=20&&!sensitive(s)&&
 !/\b(?:tbd|todo|placeholder|no evidence|unknown|hypothetical only)\b/i.test(s);
}
function signature(x){
 const fields=dimensions.map(k=>x[k]);
 if(x.kind)fields.push(x.kind);
 if(x.decision)fields.push(x.decision);
 if(x.recovery)fields.push(x.recovery.consumed,x.recovery.entitled,x.recovery.blocked);
 return fields.join('/');
}
function narrative(x){
 const labels={action:'An extra operation is permitted.',information:'Additional information is disclosed.',
 state:'The modeled state changes.',persistent:'The change survives the session.',
 denial:'An authorized user loses access.'};
 const out=dimensions.filter(k=>x[k]==='yes').map(k=>labels[k]);
 if(x.information==='no'&&x.action==='yes')out.push('No additional information was identified.');
 if(x.state==='yes'&&x.persistent==='no')out.push('No persistent change was identified.');
 if(x.kind==='field')out.push('The permitted operation returned a restricted field.');
 if(x.recovery?.consumed==='yes')out.push('The recovery code was used up.');
 if(x.recovery&&x.denial==='unknown')out.push('Loss of a valid recovery opportunity remains unproven.');
 if(!out.length)out.push('No additional consequence established.');
 if(dimensions.some(k=>x[k]==='unknown'))out.push('Some effects remain unassessed.');
 if(x.conditional)out.push('A separate conditional risk needs review.');
 return out.join(' ');
}
function assess(a,impacts,labels){
 const q=a.m.assurance.quality;
 if(q.version==='3.1'){
  requireValid(!q.effects,'Legacy reports cannot include new assessments');
  return null;
 }
 const current=q.version==='3.4',modern=current||q.version==='3.3';
 requireValid((modern||q.version==='3.2')&&Array.isArray(q.effects),'Missing effect register');
 const pending=new Map(impacts.map(i=>[i.permission,i])),linked=new Set(),seen=new Set();
 const findings=new Map(a.f.map(f=>[f.fingerprint,f])),rows=[];
 const refs=new Set(a.m.assurance.receipts.map(r=>r.reference));
 for(const u of a.l)for(const p of u.reviewed_paths)refs.add(p);
 for(const x of q.effects){
  const permission=pending.get(x.permission),f=findings.get(x.subject);
  requireValid(x.permission===undefined||permission,'Unknown or duplicate permission link');
  requireValid(x.subject===undefined||(f&&f.verdict!=='rejected'),'Invalid finding link');
  requireValid((permission||f)&&evidence(x.basis),'Effect requires an evidence basis and an active record');
  const identity=[x.permission||null,x.subject||null];
  if(current)identity.push(x.rule);
  if(modern)identity.push(x.role,x.operation);
  else requireValid(!['role','operation','kind','recovery'].some(k=>Object.hasOwn(x,k)),'Use v3.3 for role records');
  const id=hash(JSON.stringify(identity)).slice(0,16);
  requireValid(!seen.has(id),'Duplicate assessment');seen.add(id);
  for(const k of dimensions)requireValid(['yes','no','unknown'].includes(x[k]),'Invalid impact dimension');
  requireValid(x.persistent!=='yes'||x.state==='yes','Persistence requires a state change');
  requireValid(x.state!=='no'||x.persistent==='no','No state change precludes persistence');
  if(modern && x.recovery)requireValid(evidence(x.recovery.support),'Invalid recovery support');
  if(modern)require('./roles.cjs').validateEffect(x,permission,refs);
  if(permission){
   pending.delete(x.permission);
   if(!modern){
   const grant=permission.observed==='allow';
   requireValid(x.action===(grant?'yes':'no')&&x.denial===(grant?'no':'yes'),'Permission direction contradicts the assessment');
   }
  }
  if(f)linked.add(x.subject);
  const positive=dimensions.some(k=>x[k]==='yes');
  const level=f?labels.find(l=>l.id===hash(x.subject).slice(0,12)).level:'source observation';
  if(current)require('./review34.cjs').validate(x,refs,evidence,level,!!f&&q.disputes.some(d=>d.subject===x.subject&&d.decision==='open'));
  if(f?.verdict==='confirmed')requireValid(positive,'Confirmed record needs a supported effect');
  if(x.conditional){
   const c=x.conditional;
   requireValid(evidence(c.condition)&&evidence(c.consequence)&&evidence(c.support)&&
    new Set([c.condition,c.consequence,c.support].map(v=>v.trim().toLowerCase())).size===3&&refs.has(c.reference),
    'Conditional risk needs separate evidence from a reviewed path or receipt');
  }
  const row={id,permission:x.permission||null,ticket:f?hash(x.subject).slice(0,12):null,
   level,severity:f?.severity?.overall_severity||'unrated',cwe:f?.cwe||'unclassified',
   conditional:!!x.conditional,...Object.fromEntries(dimensions.map(k=>[k,x[k]]))};
  if(modern)Object.assign(row,{role:x.role,operation:x.operation,kind:x.kind,...(x.recovery?{recovery:{consumed:x.recovery.consumed,entitled:x.recovery.entitled,blocked:x.recovery.blocked}}:{})});
  if(current)Object.assign(row,{rule:x.rule,decision:x.decision});
  row.business_impact=x.decision==='disputed'?'Disputed. Review the private evidence.':narrative(row);
  rows.push(row);
 }
 requireValid(!pending.size&&a.f.every(f=>f.verdict==='rejected'||linked.has(f.fingerprint)),'Missing impact assessment');
 rows.sort((x,y)=>x.id.localeCompare(y.id));
 const counts=current?require('./review34.cjs').summarize(rows,q.excluded||[],refs,evidence):null;
 return {...(counts?{counts}:{}),permission_violations:impacts.length,confirmed_findings:a.f.filter(f=>f.verdict==='confirmed').length,
  demonstrated_findings:labels.filter(x=>x.level==='demonstrated').length,
  assessments:rows.length,positive_by_dimension:counts?.positive||Object.fromEntries(dimensions.map(k=>[k,rows.filter(r=>r[k]==='yes').length])),
  conditional_risks:rows.filter(x=>x.conditional).length,rows};
}
function render(report){
 const rows=['## Policy and business impact',
  'Permission rule deviations — '+report.permission_violations+'. Confirmed findings — '+report.confirmed_findings+'. Demonstrated findings — '+report.demonstrated_findings+'. Conditional risks — '+report.conditional_risks+'.',
  'These counts can overlap. Conditional risks are excluded from observed effects.'];
 if(report.counts){rows.push(require('./review34.cjs').render(report.counts));for(const x of report.counts.exclusions)rows.push('Excluded '+x.operation+'/'+x.role+' ('+x.rule+'). See private rationale.')}
 if(report.rows.length)rows.push('| Reference | Extra action | New information | State changed | Persists | Wrong denial | Evidence | Business impact |',
  '|---|---|---|---|---|---|---|---|');
 for(const r of report.rows)rows.push('| '+[(r.decision?r.decision+' '+r.rule+' ':'')+(r.permission||(r.role?r.operation+'/'+r.role+' ('+r.ticket+')':r.ticket)),...dimensions.map(k=>r[k]),r.level,r.business_impact].join(' | ')+' |');
 return rows.join('\n');
}
function drift(groups){
 const changed=[];
 for(const [id,entries] of groups){
  const fields=['severity','cwe','classification'].filter(k=>new Set(entries.map(e=>e[k])).size>1);
  if(fields.length)changed.push({id,fields,observations:entries});
 }
 return changed;
}
function compare(a,b){
 requireValid(a.m.repo===b.m.repo,'Different repositories');
 requireValid(a.m.assurance.quality.version===b.m.assurance.quality.version,'Reassess both revisions under the same classification version');
 const groups=new Map(),missing=[],introduced=[];
 for(const [i,run] of [a,b].entries()){
  const report=require('./quality.cjs').inspect(run).classification;
  requireValid(report,'Use v3.2 or newer reports for classification comparison');
  for(const r of report.rows){
   if(!groups.has(r.id))groups.set(r.id,[]);
   groups.get(r.id).push({round:i+1,severity:r.severity,cwe:r.cwe,classification:signature(r)});
  }
 }
 for(const [id,rows] of groups)if(rows.length===1)(rows[0].round===1?missing:introduced).push(id);
 return {same_revision:a.m.source_ref===b.m.source_ref,dimensions,changed:drift(groups),missing,introduced};
}
function benchmark(runs){
 if(!runs.some(r=>r.classifications!==undefined))return undefined;
 const groups=new Map();
 for(const run of runs){
  const items=run.classifications;
  requireValid(Array.isArray(items)&&items.length===run.reported.length&&new Set(items.map(x=>x.id)).size===items.length,'Incomplete classifications');
  for(const item of items){
   requireValid(run.reported.includes(item.id)&&ratings.includes(item.severity)&&
     typeof item.cwe==='string'&&/^(unclassified|CWE-[1-9][0-9]{0,5})$/.test(item.cwe)&&
     dimensions.every(k=>['yes','no','unknown'].includes(item[k])),'Invalid classification');
   if(!groups.has(item.id))groups.set(item.id,[]);
   groups.get(item.id).push({round:run.round,severity:item.severity,cwe:item.cwe,classification:signature(item)});
  }
 }
 return {dimensions,changed:drift(groups)};
}
module.exports={assess,render,compare,benchmark,dimensions};

