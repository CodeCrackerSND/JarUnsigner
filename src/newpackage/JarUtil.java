/*
 * To change this license header, choose License Headers in Project Properties.
 * To change this template file, choose Tools | Templates
 * and open the template in the editor.
 */

package newpackage;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.Writer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 *
 * @author Mihai
 */
public class JarUtil {
      
  private static final String CERT_SF_NAME = "META-INF/CERT.SF";
  private static final String CERT_RSA_NAME = "META-INF/CERT.RSA";

  private static final String CERT_SF_NAME_Star = "META-INF/*.SF";
  private static final String CERT_RSA_NAME_Star = "META-INF/*.RSA";
  
  public static boolean MatchesAsterix(String entryname, String TobeThere)
  {
      int pos = TobeThere.indexOf('*');
      if (pos<=0) return false;
          
        String before = TobeThere.substring(0, pos);
        String after = TobeThere.substring(pos+1);
        
        if (!entryname.startsWith(before))
            return false;
        
        if (!entryname.endsWith(after))
            return false;
        
        return true;
  }
  
    public static byte[] GetJarEntry(String jarpath, String entryname)
    {
        byte[] entrybytes = null;
        try
        {
        
        JarFile jf = new JarFile(jarpath,false);
        Enumeration<JarEntry> entries = jf.entries();
        
        while (entries.hasMoreElements())
        {
        JarEntry entry = entries.nextElement();
        if (entry == null)
        break;
        
        if (entryname.indexOf('*')>0)
        {
        if (!MatchesAsterix(entry.getName(), entryname))
            continue;
        }
        else
        {
        if (entry.getName().contains(entryname))
        continue;
        }
        
InputStream instream = jf.getInputStream(entry);
ByteArrayOutputStream bos = new ByteArrayOutputStream();
int next = instream.read();
while (next > -1)
{
    bos.write(next);
    next = instream.read();
}
bos.flush();
entrybytes = bos.toByteArray();

        }
        }
        catch(Exception exc)
        {
        
        }
        
        return entrybytes;
        
    }
    
    // Do not use JarFile and JarEntry use instead ZipFile and ZipEntry: much faster!
    public static boolean ContainsZipEntry(String jarpath, String entryname)
    {
    try
    {
    ZipFile zf = new ZipFile(jarpath);
    ZipEntry entry = zf.getEntry(entryname);
    if (entry==null) return false;
    
    return true;
    
        }
        catch(Exception exc)
        {
        return false;
        }
    }
    
    // Do not use JarFile and JarEntry use instead ZipFile and ZipEntry: much faster!
    public static byte[] GetZipEntry(String jarpath, String entryname)
    {
        byte[] entrybytes = null;
        try
        {
        
    ZipFile zf = new ZipFile(jarpath);
    ZipEntry entry = zf.getEntry(entryname);
    if (entry==null) return null;

InputStream instream = zf.getInputStream(entry);
ByteArrayOutputStream bos = new ByteArrayOutputStream();
int next = instream.read();
while (next > -1)
{
    bos.write(next);
    next = instream.read();
}
bos.flush();
entrybytes = bos.toByteArray();
return entrybytes;
        
        }
        catch(Exception exc)
        {
        return null;
        }
        

        
    }
    
    public static boolean IsJarSigned(String jarpath)
    {
    byte[] bytes = GetJarEntry(jarpath, CERT_SF_NAME);
    if (bytes!=null&&bytes.length>0)
        return true;
    
    bytes = GetJarEntry(jarpath, CERT_SF_NAME_Star);
    if (bytes!=null&&bytes.length>0)
        return true;
    
    return false;
    }
    
    
    public static boolean IsJarArchive(String jarpath)
    {
    if (jarpath==null||jarpath.isEmpty()) return false;
    
    try
    {
    File file = new File(jarpath);
    if (!file.exists()) return false;
    
    if (file.length()<10) return false;
    
    InputStream in = new FileInputStream(file);
    byte[] twobytes = new byte[2];
    int count = in.read(twobytes, 0, twobytes.length);
    if (count!=2) return false;
    if (twobytes[0]=='P'&&twobytes[1]=='K')
    return true;
    else
    return false;
    }
    catch(Exception exc)
    {
    return false;
    }
        
    }
    
       
    public static void CopyEntries(String injarpath,String outjar, boolean remove_CERT_RSA)
    {  // X509Certificate cert contains PunblicKey
    
        try
        {
        
        JarFile jf = new JarFile(injarpath,false);
        Enumeration<JarEntry> entries = jf.entries();
        
        FileOutputStream os = new FileOutputStream(new File(outjar));
        JarOutputStream jos = new JarOutputStream(os);
        
        Manifest manifest = GetNewManifest(injarpath);
        
        while (entries.hasMoreElements())
        {
        JarEntry entry = entries.nextElement();
        if (entry == null)
        break;
        
        if (entry.getName().equals(JarFile.MANIFEST_NAME)||entry.getName().equals(CERT_SF_NAME)||
                (remove_CERT_RSA&&entry.getName().equals(CERT_RSA_NAME)))
        continue;
        
        if (MatchesAsterix(entry.getName(), CERT_SF_NAME_Star)||
           (remove_CERT_RSA&&MatchesAsterix(entry.getName(), CERT_RSA_NAME_Star)))
        continue;
        
InputStream instream = jf.getInputStream(entry);
ByteArrayOutputStream bos = new ByteArrayOutputStream();
int next = instream.read();
while (next > -1)
{
    bos.write(next);
    next = instream.read();
}
bos.flush();
byte[] entrybytes = bos.toByteArray();
        
            JarEntry destEntry = new JarEntry(entry.getName());
            jos.putNextEntry(destEntry);
            jos.write(entrybytes);
            jos.closeEntry();
    }
        
      // MANIFEST.MF
      JarEntry je = new JarEntry(JarFile.MANIFEST_NAME);
      // je.setTime(timestamp);
      jos.putNextEntry(je);
      manifest.write(jos);
                 
        // Finaly close:
        jos.closeEntry();
        jos.close();
        jf.close();
        os.close();
        
        
        }
        catch(Exception exc)
        {

        }
        
    
}
    

    
     /** Add the SHA1 of every file to the manifest, creating it if necessary. */
  private static Manifest GetNewManifest(String jar_filename) throws IOException,
      GeneralSecurityException {
    JarFile jar = new JarFile(jar_filename,false);
    
    Manifest input = null;
    try
    {
    input = jar.getManifest();
    }
    catch(Exception exc)
    {
    }
    
    Manifest output = new Manifest();
    Attributes main = output.getMainAttributes();
    if (input != null)
    {
    //main.putAll(input.getMainAttributes());
    Attributes attrs = (Attributes) input.getMainAttributes();
    for (Iterator it = attrs.keySet().iterator(); it.hasNext();)
    {
      Attributes.Name attrName = (Attributes.Name) it.next();
      String attrValue = attrs.getValue(attrName);
      main.putValue(attrName.toString(), attrValue);
      
    }
    }
    else
    {
      main.putValue("Manifest-Version", "1.0");
    }
    
    jar.close();

    return output;
  }
    
    
       public static String stripExtension(String str)
       {
        // Handle null case specially.
        if (str == null) return null;
        
        // Get position of last '.'.
        int pos = str.lastIndexOf(".");

        // If there wasn't any '.' just return the string as is.
        if (pos == -1) return str;

        // Otherwise return the string, up to the dot.
        return str.substring(0, pos);
    }
      
       public static String GetExtension (String fileName)
       {
String extension = "";

int i = fileName.lastIndexOf('.');
int p = Math.max(fileName.lastIndexOf('/'), fileName.lastIndexOf('\\'));

if (i > p)
{
    extension = fileName.substring(i+1);
}

return extension;
    
       }
}
