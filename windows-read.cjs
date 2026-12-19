// Windows PowerShell compiles the small, local interop helper in a separate process.
const {spawnSync}=require('node:child_process'), path=require('node:path');
module.exports=function(file,max,ErrorType){
 const p=path.resolve(file);
 if(!/^[A-Za-z]:\\/.test(p)||p.slice(3).split('\\').some(x=>!x||/[. ]$|[:*?"<>|\x00-\x1f]/.test(x)||/^(con|nul|aux|prn|com\d|lpt\d)(\.|$)/i.test(x)))
   throw new ErrorType('expected a local disk file');
 const ps=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
 const result=spawnSync(ps,['-NoProfile','-NonInteractive','-Command',
   "$ErrorActionPreference='Stop'; Add-Type -TypeDefinition ([IO.File]::ReadAllText($env:READ_SOURCE)); exit [AuditReader]::Copy($env:READ_PATH,[int]$env:READ_MAX)"],
   {env:{SystemRoot:process.env.SystemRoot,TEMP:process.env.TEMP,TMP:process.env.TMP,PATH:path.dirname(ps)+';'+path.dirname(path.dirname(ps))+';'+path.join(process.env.SystemRoot,'System32'),READ_SOURCE:path.join(__dirname,'AuditReader.cs'),READ_PATH:p,READ_MAX:String(max)},cwd:__dirname,timeout:12000,maxBuffer:max+65536,windowsHide:true});
 if(result.status===3)throw new ErrorType('input exceeds '+max+' byte limit');
 if(result.status!==0||result.error) throw new ErrorType('cannot safely open local regular file (check reparse points, access and Windows PowerShell Add-Type)');
 try{return new TextDecoder('utf-8',{fatal:true}).decode(result.stdout)}
 catch{throw new ErrorType('input is not valid UTF-8')}
};
