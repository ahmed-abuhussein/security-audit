'use strict';
// Assemble a local plugin around a clean release directory, without editing it.
const fs=require('node:fs'),path=require('node:path');
function build(dest){
 const target=path.resolve(dest),version=fs.readFileSync(path.join(__dirname,'VERSION'),'utf8').trim();
 if(!/^\d+\.\d+\.\d+-beta\.\d+$/.test(version))throw Error('Invalid release version');
 const relative=path.relative(__dirname,target);
 if(!relative||(!relative.startsWith('..'+path.sep)&&!path.isAbsolute(relative)))throw Error('Choose a new sibling directory');
 if(fs.realpathSync(path.dirname(target))!==path.dirname(fs.realpathSync(__dirname)))throw Error('Adapter must be a sibling of the extracted package');
 if(fs.existsSync(path.join(__dirname,'.git')))throw Error('Use a clean release extraction');
 fs.mkdirSync(target);
 const plugin=path.join(target,'.claude-plugin');
 fs.mkdirSync(plugin);
 fs.writeFileSync(path.join(plugin,'plugin.json'),JSON.stringify({name:'local-review',version,description:'Offline review of supplied evidence'}));
 fs.cpSync(__dirname,path.join(target,'skills','security-audit'),{recursive:true,errorOnExist:true,force:false});
}
if(require.main===module)build(process.argv[2]);
module.exports=build;
