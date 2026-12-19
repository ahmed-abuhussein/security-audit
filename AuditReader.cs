using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AuditReader {
 [StructLayout(LayoutKind.Sequential)] struct Name {public ushort len,cap; public IntPtr text;}
 [StructLayout(LayoutKind.Sequential)] struct Attr {public int size; public IntPtr root,name; public uint flags; public IntPtr sd,sq;}
 [StructLayout(LayoutKind.Sequential)] struct Status {public IntPtr code,info;}
 [StructLayout(LayoutKind.Sequential)] struct Info {public uint flags,c1,c2,a1,a2,w1,w2,volume,hi,lo,links,id1,id2;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr sa,uint disp,uint flags,IntPtr template);
 [DllImport("kernel32.dll")] static extern uint GetFileType(SafeFileHandle h);
 [DllImport("kernel32.dll")] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info i);
 [DllImport("ntdll.dll")] static extern int NtCreateFile(out SafeFileHandle h,uint access,ref Attr attr,out Status status,IntPtr size,uint flags,uint share,uint disp,uint options,IntPtr ea,uint len);
 static void Check(SafeFileHandle h,bool dir){
  Info i;
  if(h.IsInvalid||GetFileType(h)!=1||!GetFileInformationByHandle(h,out i)||(i.flags&0x410)!=(dir?16:0)||(!dir&&i.links!=1)) throw new IOException();
 }
 // Open a single child relative to the already checked handle. Never follow a reparse point.
 static SafeFileHandle Child(SafeFileHandle parent,string part,bool dir){
  Name n=new Name(); n.len=n.cap=checked((ushort)(part.Length*2)); n.text=Marshal.StringToHGlobalUni(part);
  Attr a=new Attr(); a.size=Marshal.SizeOf(a); a.root=parent.DangerousGetHandle(); a.flags=64; a.name=Marshal.AllocHGlobal(Marshal.SizeOf(n));
  try{
   Marshal.StructureToPtr(n,a.name,false); Status s; SafeFileHandle h;
   if(NtCreateFile(out h,dir?0x1000a0u:0x100081u,ref a,out s,IntPtr.Zero,0,dir?3u:1u,1,0x200020u|(dir?1u:64u),IntPtr.Zero,0)!=0) throw new IOException();
   return h;
  } finally {GC.KeepAlive(parent); Marshal.FreeHGlobal(n.text); Marshal.FreeHGlobal(a.name);}
 }
 public static int Copy(string path,int max){
  var drive=new DriveInfo(path.Substring(0,3)); if(drive.DriveType!=DriveType.Fixed)return 2;
  var h=CreateFile(path.Substring(0,3),0x1000a0,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  try{
   Check(h,true); string[] parts=path.Substring(3).Split('\\');
   for(int i=0;i<parts.Length;i++){
    bool dir=i<parts.Length-1;
    var next=Child(h,parts[i],dir); h.Dispose(); h=next; Check(h,dir);
   }
   using(var f=new FileStream(h,FileAccess.Read)){
    if(f.Length>max)return 3;
    var output=Console.OpenStandardOutput(); byte[] b=new byte[65536]; int count;
    while((count=f.Read(b,0,b.Length))>0){max-=count;if(max<0)return 3;output.Write(b,0,count);}
    output.Flush(); return 0;
   }
  }finally{h.Dispose();}
 }
}
