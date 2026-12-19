// PowerShell compiles the small, local interop helper in a separate process.
const {existsSync}=require('node:fs');
const {spawnSync}=require('node:child_process'), path=require('node:path');
module.exports=function(file,max,ErrorType){
 const p=path.resolve(file);
 if(!/^[A-Za-z]:\\/.test(p)||p.slice(3).split('\\').some(x=>!x||/[. ]$|[:*?"<>|\x00-\x1f]/.test(x)||/^(con|nul|aux|prn|com\d|lpt\d)(\.|$)/i.test(x)))
   throw new ErrorType('expected a local disk file');
 // Prefer the machine-wide PowerShell 7 host (in-process C# compiler).
 // Never resolve a host from PATH or retry a rejected read using a different host.
 const root=process.env.SystemRoot, system32=path.join(root,'System32');
 const modern=path.join(path.parse(root).root,'Program Files','PowerShell','7','pwsh.exe');
 const ps=existsSync(modern) ? modern : path.join(system32,'WindowsPowerShell','v1.0','powershell.exe');
 const home=path.dirname(ps);
 const result=spawnSync(ps,['-NoLogo','-NoProfile','-NonInteractive','-Command',
   "$ErrorActionPreference='Stop'; Add-Type -TypeDefinition ([IO.File]::ReadAllText($env:READ_SOURCE)); exit [AuditReader]::Copy($env:READ_PATH,[int]$env:READ_MAX)"],
   {
     env:{
       SystemRoot:root,windir:root,TEMP:process.env.TEMP,TMP:process.env.TMP,
       PATH:home+';'+system32,PSModulePath:path.join(home,'Modules'),
       POWERSHELL_TELEMETRY_OPTOUT:'1',POWERSHELL_UPDATECHECK:'Off',
       READ_SOURCE:path.join(__dirname,'AuditReader.cs'),READ_PATH:p,READ_MAX:String(max)
     },
     stdio:['ignore','pipe','pipe'],cwd:__dirname,timeout:12000,maxBuffer:max+65536,windowsHide:true
   });
 if(result.error?.code==='ETIMEDOUT')throw new ErrorType('Windows file reader timed out');
 if(result.status===3)throw new ErrorType('input exceeds '+max+' byte limit');
 if(result.status!==0||result.error) throw new ErrorType('cannot safely open local regular file (check reparse points, access and PowerShell Add-Type)');
 try{return new TextDecoder('utf-8',{fatal:true}).decode(result.stdout)}
 catch{throw new ErrorType('input is not valid UTF-8')}
};
