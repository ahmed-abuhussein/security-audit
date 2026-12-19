'use strict';
// Starter records. Nothing here reads a target or claims evidence that was not supplied.
const {randomUUID}=require('node:crypto'),path=require('node:path');
const L=require('./validate-coverage-ledger.cjs'),V=require('./assurance.cjs');
const files={'run-metadata':'m','threat-model':'t','coverage-ledger':'l',findings:'f',remediation:'r','web-review':'w'};
function check(ok,msg){if(!ok)throw Error(msg)}
function webTemplate(){
 return Object.fromEntries(Object.entries(require('./web-controls.json')).map(([k,next])=>[k,{state:'unknown',basis:'No evidence supplied',next}]));
}
function metadata(o,quality){
 return {run_id:o.run_id||'run-'+randomUUID(),repo:o.repo,target:o.target,source_ref:o.ref,profile:'standard',scope:'full',scope_paths:[],
  budget:null,spent:0,web:o.web,execution_policy:'sandboxed-source-and-local-only',companions:[],prior_runs:[],shared_file_owner:o.owner,
  run_status:'in_progress',assurance:{version:3,as_of:V.day(),owner:o.owner,reviews:[],history:[],risks:[],receipts:[],quality}};
}
function options(args){
 const o={owner:'review-lead',web:true},names={'--repo':'repo','--ref':'ref','--target':'target','--owner':'owner'};
 for(let i=0;i<args.length;i++){
  if(args[i]==='--no-web')o.web=false;
  else{check(names[args[i]]&&args[i+1]&&!args[i+1].startsWith('--'),'Use init NEW_DIRECTORY --repo NAME --ref REVISION --target ABSOLUTE_PATH');o[names[args[i]]]=args[++i]}
 }
 check(o.repo&&o.ref&&o.target,'Use init NEW_DIRECTORY --repo NAME --ref REVISION --target ABSOLUTE_PATH');
 check(path.isAbsolute(o.target),'Target must be an absolute path');
 return o;
}
// An unfinished run. The recorded assumption and the unknown controls hold release until they are replaced.
function starter(args){
 const o=options(args),todo='Not recorded yet';
 return {m:metadata(o,{version:'3.4',permissions:[],disputes:[],effects:[]}),
  t:{repo:o.repo,source_ref:o.ref,assets:[todo],roles:[todo],boundaries:[todo],controls:[],
   assumptions:['The threat model has not been completed'],accepted_risks:[],exclusions:[],history:[todo]},
  l:[],f:[],r:[],w:o.web?webTemplate():{}};
}
// Fill in canonical IDs and order. Evidence and status stay exactly as supplied.
function ledgerIds(units){
 check(Array.isArray(units),'Expected a ledger array');
 const out=units.map(u=>{
  check(u&&typeof u==='object'&&u.canonical_refs,'Each unit needs canonical_refs');
  let coverage_id;try{coverage_id=L.canonicalCoverageId(u.canonical_refs)}catch{throw Error('Invalid canonical_refs')}
  return {...u,coverage_id};
 });
 return out.sort((a,b)=>a.coverage_id<b.coverage_id?-1:a.coverage_id>b.coverage_id?1:0);
}
// A small fictional completed run. Dates are relative to today so that the example never expires.
function example(){
 const today=V.day(),due=new Date(Date.parse(today)+30*86400000).toISOString().slice(0,10);
 const ref='fictional-revision-1',id='notes-print-missing-author-check',file='src/notes/print.js';
 const m=metadata({run_id:'example-run',repo:'fictional-notes',ref,target:path.resolve('/fictional-notes'),owner:'review-lead',web:false},
  {version:'3.4',permissions:[],disputes:[],no_pairs:'Printing is the only operation with an author-only rule in this example.',
   effects:[{subject:id,rule:'author-only-print',decision:'settled',evidence_level:'independently reviewed',kind:'grant',role:'staff-peer',operation:'print',
    action:'yes',information:'no',state:'no',persistent:'no',denial:'no',basis:'The print handler omits the author comparison that the written policy requires.'}]});
 Object.assign(m,{run_status:'complete',spent:2});
 const g=m.assurance;
 g.history=[{by:'review-lead',on:today,event:'opened',snapshot:V.hash('fictional input manifest')}];
 const sign=(subject,reference,observation)=>{
  const x={subject:'review/'+subject,by:'reviewer-b',on:today,ref,reference,observation};
  g.receipts.push(x);
  g.reviews.push({subject,by:'reviewer-b',on:today,ref,decision:'approved',proof:V.receipt(x)});
 };
 sign('coverage','Fictional review note dated today, section one','The print route was read in full and compared with the written policy.');
 sign(id,'Fictional review note dated today, section two','The handler returns a print grant without comparing author and requester.');
 const refs={surface:file+'#print',boundary:'policy.md#author-only-print',subsystem:'notes',attack_class:'web-controls.json#authorization'};
 const l=ledgerIds([{coverage_id:'',canonical_refs:refs,surface:'Print a note',boundary:'Only the author may print',subsystem:'Notes',attack_class:'Authorization',
  starting_paths:[file],ordinary_attack_class_block:null,selected_companion_blocks:[],excluded_blocks:[],prior_status:'new',attempts:[],wave:1,status:'candidate',
  agent_id:'reader-a',reviewed_paths:[file],
  local_checks:[{agent_id:'reader-a',reviewed_paths:[file],invariant:'Only the author receives a print grant.',method:'source',result:'The author comparison is absent.',artifact:null}],
  result_fingerprints:[id],unresolved:[]}]);
 const f=[{verdict:'confirmed',fingerprint:id,title:'Staff can print a note they did not write',
  description:'A staff member who can read a note also receives the print operation.',
  root_cause:'The print handler checks staff membership and omits the author comparison.',intended_behavior:'Only the author of a note may print it.',
  trace:[{kind:'sink',file,line:12,scope:'print',description:'The grant is returned to any staff member.'}],
  evidence:[{file,line:12,description:'No author comparison precedes the grant.'}],conditions:[],
  execution:{method:'source',attacker_perspective:'A staff member who did not write the note.',payloads:['Identifier of a note written by someone else'],
   instructions:['Follow the request from the route to the grant in the supplied source.'],observed_result:'The source returns a print grant. Nothing was run.'},
  remediation:{strategy:'Compare the author with the requester on the server before granting print.'},
  severity:{likelihood:{score:'medium',reason:'Any staff member can send the request.'},impact:{score:'low',reason:'The note was already readable by the same person.'},overall_severity:'low'},
  confidence:{score:'medium',reason:'Based on reading the source.'},cwe:'CWE-862'}];
 return {m,t:{repo:m.repo,source_ref:ref,assets:['Notes'],roles:['Author','Staff'],boundaries:['Author-only printing'],controls:['Staff membership check'],
   assumptions:[],accepted_risks:[],exclusions:[],history:['First review of this fictional revision']},
  l,f,r:[{fingerprint:id,owner:'notes-team',status:'open',updated:today,due}],w:{}};
}
module.exports={files,starter,example,ledgerIds,webTemplate};
