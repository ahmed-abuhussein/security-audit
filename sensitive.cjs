'use strict';
// Pattern checks for credentials and contact details. Incomplete by design, so manual review still applies.
// Repeats are bounded and prefixes are anchored to keep the checks near linear on large input.
const known=[
 /TEST_ONLY_DO_NOT_SHARE/,
 /-----BEGIN [^-]{0,64}PRIVATE KEY/i,
 /(?<![A-Za-z0-9])(?:sk-[\w-]{12}|gh[pousr]_\w{12}|github_pat_\w{12}|AKIA\w{12}|ASIA\w{12}|AIza[\w-]{12})/i,
 /(?<![A-Za-z0-9])(?:[sr]k_(?:live|test)_\w{10}|whsec_\w{10}|xox[a-z]-[\w-]{10}|xapp-[\w-]{10}|glpat-[\w-]{10}|npm_[A-Za-z0-9]{20}|hf_[A-Za-z0-9]{20}|ya29\.[\w-]{10})/i,
 /(?<![A-Za-z0-9])eyJ[\w-]{1,2048}\.[\w-]{1,8192}\.[\w-]/i,
 /:\/\/[^\s\/@:]{0,256}:[^\s@\/]{1,256}@/
];
const prose=[
 /bearer\s{1,200}\S/i,
 /authorization\s{0,200}(?:["']\s{0,200})?[:=]\s{0,200}["']?(?:basic|digest|negotiate)\s{1,200}\S/i,
 /(?<![A-Za-z0-9])basic\s{1,200}(?=[A-Za-z+\/]{0,256}[0-9=])[A-Za-z0-9+\/]{8}/i,
 /[\w.+-]@[\w.-]{1,253}\.\w/,
 /https?:\/\/[^\s?@:]{1,2048}[:?@]\S/i
];
const names='(api[_-]?key|password|passwd|secret|authorization|token)';
const assigned=new RegExp(names+'\\s{0,200}(?:["\']\\s{0,200})?[:=](\\s{0,200})(["\']?)([^\\s"\']{1,256})(?=(\\s{1,20}[a-z])?)','gi');
const empty=/^(?:[{[(]+[\]})]*,?|\[redacted\]\S{0,4}|<redacted>\S{0,4})$/i;

// Evidence, metadata and exports. Any assigned value counts, except a plain sentence such as "Authorization: server side check".
function sensitive(value){
 const s=String(value);
 if(known.some(r=>r.test(s))||prose.some(r=>r.test(s)))return true;
 for(const [,name,gap,quote,text,next] of s.matchAll(assigned)){
  if(empty.test(text))continue;
  const sentence=/^(?:token|authorization)$/i.test(name)&&!quote&&gap&&next&&/^[A-Za-z]{1,14}$/.test(text);
  if(!sentence)return true;
 }
 return false;
}

// Source files in a proposed patch. Ordinary code such as "token = readToken()" is allowed. Literal values are not.
const literal=new RegExp(names+'\\w{0,40}\\s{0,200}(?:["\'`]\\s{0,200})?(?::|=(?![=>]))\\s{0,200}(["\'`])([^\\s"\'`]{4,256})\\2','gi');
const bare=new RegExp(names+'\\w{0,40}[ \\t]{0,200}[:=][ \\t]{0,200}([^\\s"\'`,;(){}\\[\\]]{7,256})[ \\t]{0,200}(?=[,;#]|\\r?$)','gim');
function sensitiveSource(value){
 const s=String(value);
 if(known.some(r=>r.test(s)))return true;
 for(const [,,,text] of s.matchAll(literal))if(!/\$\{/.test(text))return true;
 for(const [,,text] of s.matchAll(bare))
  if(/[0-9]/.test(text)&&/[A-Za-z]/.test(text)&&!/^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+$/.test(text))return true;
 return false;
}

// Every readable form of an export, so that an escape or a percent sequence cannot hide a value.
function readings(text){
 const plain=text.normalize('NFKC').replace(/[\u200B-\u200F\u2060\uFEFF]/g,'');
 const unescaped=plain.replace(/\\u([0-9a-f]{4})/gi,(_,h)=>String.fromCharCode(parseInt(h,16)));
 const decoded=unescaped.replace(/(?:%[0-9a-f]{2})+/gi,run=>{
  try{return decodeURIComponent(run)}catch{return run.replace(/%([0-7][0-9a-f])/gi,(_,h)=>String.fromCharCode(parseInt(h,16)))}
 });
 const out=[text,plain,unescaped,decoded];
 let parsed;try{parsed=JSON.parse(text.replace(/^\uFEFF/,''))}catch{return out}
 const stack=[parsed];
 while(stack.length){
  const x=stack.pop();
  if(typeof x==='string')out.push(x);
  else if(x&&typeof x==='object')for(const [k,v] of Object.entries(x)){
   out.push(k);stack.push(v);
   if(typeof v==='string'&&v&&!Array.isArray(x))out.push(k+'="'+v+'"');
  }
 }
 return out;
}
module.exports={sensitive,sensitiveSource,readings};
