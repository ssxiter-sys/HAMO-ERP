const {app,BrowserWindow,ipcMain,dialog}=require('electron');
const path=require('node:path');const fs=require('node:fs');const DB=require('./db');
let win,session=null,dbPath,backupTimer,lastBackupError=null;
const backupDir=()=>path.join(app.getPath('userData'),'backups');
function backupStatus(){
 const dir=backupDir();fs.mkdirSync(dir,{recursive:true});
 const files=fs.readdirSync(dir).filter(x=>/^hamo-erp-\d{8}-\d{6}\.sqlite$/.test(x)).sort().reverse();
 return {lastBackup:files.length?fs.statSync(path.join(dir,files[0])).mtime.toISOString():null,count:files.length,location:dir,lastError:lastBackupError,externalBackupRequired:true};
}
function autoBackup(){
 const dir=backupDir();fs.mkdirSync(dir,{recursive:true});
 const now=new Date();const stamp=now.getFullYear()+String(now.getMonth()+1).padStart(2,'0')+String(now.getDate()).padStart(2,'0')+'-'+String(now.getHours()).padStart(2,'0')+String(now.getMinutes()).padStart(2,'0')+String(now.getSeconds()).padStart(2,'0');
 let file=path.join(dir,'hamo-erp-'+stamp+'.sqlite');if(fs.existsSync(file)){const latest=backupStatus();return latest;}
 DB.backup(file);lastBackupError=null;
 const files=fs.readdirSync(dir).filter(x=>/^hamo-erp-\d{8}-\d{6}\.sqlite$/.test(x)).sort().reverse();
 for(const old of files.slice(30))fs.unlinkSync(path.join(dir,old));
 return backupStatus();
}
app.whenReady().then(()=>{
  dbPath=path.join(app.getPath('userData'),'hamo-erp.sqlite');DB.init(dbPath);
  // A failed backup must not prevent the application from opening.
  try{autoBackup()}catch(err){lastBackupError=String(err.message||err);console.error('تعذر النسخ الاحتياطي التلقائي:',err)}
  backupTimer=setInterval(()=>{try{autoBackup()}catch(err){lastBackupError=String(err.message||err);console.error('تعذر النسخ الاحتياطي التلقائي:',err)}},6*60*60*1000);
  backupTimer.unref?.();
  win=new BrowserWindow({width:1350,height:850,minWidth:960,minHeight:650,backgroundColor:'#f4f7fb',webPreferences:{preload:path.join(__dirname,'preload.js'),contextIsolation:true,nodeIntegration:false,sandbox:false}});
  win.setMenuBarVisibility(false);win.loadFile(path.join(__dirname,'app','index.html'));
});
ipcMain.handle('erp:state',()=>({setup:DB.firstRun(),user:session}));
ipcMain.handle('erp:setup',(_e,data)=>{DB.setup(data.username,data.password,data.name);return {ok:true};});
ipcMain.handle('erp:login',(_e,data)=>{session=DB.login(data.username,data.password);return session;});
ipcMain.handle('erp:logout',()=>{session=null;return true;});
ipcMain.handle('erp:api',(_e,{action,data})=>DB.api(session,action,data));
ipcMain.handle('erp:backup',async()=>{if(!session||session.role!=='admin')throw Error('للمدير فقط');const {canceled,filePath}=await dialog.showSaveDialog(win,{title:'حفظ نسخة احتياطية',defaultPath:'hamo-erp-backup.sqlite',filters:[{name:'SQLite',extensions:['sqlite']}]});if(canceled||!filePath)return false;DB.backup(filePath);return true;});
ipcMain.handle('erp:backupStatus',()=>{if(!session||session.role!=='admin')throw Error('للمدير فقط');return backupStatus()});
ipcMain.handle('erp:autoBackup',()=>{if(!session||session.role!=='admin')throw Error('للمدير فقط');try{return autoBackup()}catch(err){lastBackupError=String(err.message||err);throw err}});
app.on('window-all-closed',()=>{app.quit();});
