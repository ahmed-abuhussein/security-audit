'use strict';
const dimensions=['action','information','state','persistent','denial'];
const key=x=>typeof x==='string'&&/^[a-z][a-z0-9_-]{1,63}$/.test(x);
function check(ok,message){if(!ok)throw Error(message)}
function validate(x,refs,evidence,level,open){
 check(key(x.rule)&&['settled','disputed'].includes(x.decision),'A stable rule and decision are required');
 check(!open||x.decision==='disputed','Open disagreements cannot be settled');
 check(x.decision!=='disputed'||evidence(x.reason),'Disputes need a reason');
 check(!x.evidence_level||x.evidence_level===level,'Evidence label contradicts verified records');
 if(x.kind==='refusal'||x.denial==='yes'){
  const p=x.entitlement;
  check(p&&refs.has(p.reference)&&evidence(p.rule)&&evidence(p.observation)&&p.rule.trim()!==p.observation.trim(),
   'Cite the entitlement and observed refusal separately');
  check(p.requested==='yes'&&p.guaranteed==='yes','A mistaken denial requires a request and a guarantee');
 }
 if(x.entitlement)check(x.denial==='yes','Only a supported denial can carry a guarantee');
}
function summarize(rows,excluded,refs,evidence){
 const seen=new Set(),groups=new Map(),roles=new Set(),ops=new Set();
 for(const r of rows){
  const id=r.operation+'/'+r.rule+'/'+r.role;
  check(!seen.has(id),'Duplicate operation, rule and role');seen.add(id);
  if(r.decision!=='settled')continue;
  const k=r.operation+'/'+r.rule;
  check(!groups.has(k)||groups.get(k)===r.kind,'Separate different violation types under distinct rules');
  groups.set(k,r.kind);roles.add(r.role);ops.add(r.operation);
 }
 for(const x of excluded){
  const id=x.operation+'/'+x.rule+'/'+x.role;
  check([x.operation,x.rule,x.role].every(key)&&refs.has(x.reference)&&evidence(x.reason)&&!seen.has(id),'Unsupported or overlapping exclusion');
  seen.add(id);
 }
 const settled=rows.filter(x=>x.decision==='settled');
 return {operations:ops.size,violations:groups.size,role_groups:roles.size,settled_rows:settled.length,
  disputed_rows:rows.length-settled.length,excluded_rows:excluded.length,
  exclusions:excluded.map(({operation,rule,role})=>({operation,rule,role})),
  source_rows:rows.filter(x=>x.level==='source observation').length,
  demonstrated_rows:settled.filter(x=>x.level==='demonstrated').length,
  positive:Object.fromEntries(dimensions.map(k=>[k,settled.filter(x=>x[k]==='yes').length]))};
}
function render(t){
 return 'Settled operations '+t.operations+' · Policy violations '+t.violations+' · Role groups '+t.role_groups+
  ' · Settled rows '+t.settled_rows+' · Disputed rows '+t.disputed_rows+' · Excluded rows '+t.excluded_rows+
  ' · Demonstrated settled rows '+t.demonstrated_rows+'.';
}
function diagnostics(truth,results){
 const fields=[...dimensions,'decision'],history=new Map(),counts={missing:0,unknown:0,asserted:0,matching:0,disputed_rows:0,absent_rows:0};
 for(const [round,found] of results){
  for(const id of new Set([...truth.keys(),...found.keys()])){
   if(!history.has(id))history.set(id,new Map());
   const want=truth.get(id),got=found.get(id);
   history.get(id).set(round,got);
   if(!want)continue;
   if(!got){counts.absent_rows++;continue}
   if(got.decision==='disputed')counts.disputed_rows++;
   for(const k of dimensions){
    if(got[k]==='missing')counts.missing++;
    else if(got[k]==='unknown')counts.unknown++;
    else {counts.asserted++;if(got[k]===want[k])counts.matching++}
   }
  }
 }
 const changes=[];
 for(const [id,h] of history){
  const changed=fields.filter(k=>new Set(results.map(([round])=>h.get(round)?.[k]??'absent')).size>1);
  if(changed.length)changes.push({id,fields:changed});
 }
 const possible=truth.size*results.length*dimensions.length;
 return {...counts,possible,completeness:possible?(counts.asserted+counts.unknown)/possible:null,
  asserted_match:counts.asserted?counts.matching/counts.asserted:null,changes};
}
module.exports={validate,summarize,render,diagnostics};
