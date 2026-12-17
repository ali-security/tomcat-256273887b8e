/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.session;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.After;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Manager;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterServletContext;
import org.apache.tomcat.util.http.fileupload.FileUtils;

/**
 * Confirms that the {@link File} {@link FileStore} uses to read, write and
 * delete a session is the one that was checked to be located inside the
 * storage directory.
 */
public class TestFileStore {

    private static final String STORAGE_DIR_NAME = "SESS_TEMP_TFS";
    private static final String OUTSIDE_SESSION_ID = "outside";

    private final Manager manager = new StandardManager();

    private File base;
    private File storageDir;
    private File outsideSessionFile;
    private FileStore fileStore;


    @Before
    public void setUp() throws Exception {
        base = Files.createTempDirectory("TestFileStore").toFile();

        storageDir = new File(base, STORAGE_DIR_NAME);
        Assert.assertTrue(storageDir.mkdir());

        outsideSessionFile = new File(base, OUTSIDE_SESSION_ID + ".session");
        Assert.assertTrue(outsideSessionFile.createNewFile());

        TesterContext testerContext = new TesterContext();
        testerContext.setServletContext(new TesterServletContext());
        manager.setContext(testerContext);

        fileStore = new FileStore();
        fileStore.setManager(manager);
        fileStore.setDirectory(storageDir.getAbsolutePath());
    }


    @After
    public void tearDown() throws IOException {
        if (base != null && base.exists()) {
            FileUtils.deleteDirectory(base);
        }
    }


    private static void createSymbolicLink(Path link, Path target) throws IOException {
        try {
            Files.createSymbolicLink(link, target);
        } catch (UnsupportedOperationException | IOException e) {
            // e.g. Windows without the privilege to create symbolic links
            Assume.assumeNoException("Unable to create symbolic links", e);
        }
    }


    private File checkedFile(String id) throws Exception {
        Method fileMethod = FileStore.class.getDeclaredMethod("file", String.class);
        fileMethod.setAccessible(true);
        return (File) fileMethod.invoke(fileStore, id);
    }


    /**
     * CVE-2022-23181: the location of a session file is checked using its
     * canonical path. The File that is then used to read, write or delete the
     * session must be the canonical File that was checked rather than the
     * original path, else replacing a symbolic link in the original path
     * between the check and the use redirects the I/O outside the storage
     * directory.
     */
    @Test
    public void testSymbolicLinkReplacedAfterCheck() throws Exception {
        File targetSessionFile = new File(storageDir, "target.session");
        Assert.assertTrue(targetSessionFile.createNewFile());
        Path link = new File(storageDir, "link.session").toPath();
        createSymbolicLink(link, targetSessionFile.toPath());

        // The link points inside the storage directory so the check passes
        File checked = checkedFile("link");
        Assert.assertNotNull(checked);

        // A local attacker replaces the link after the check
        Files.delete(link);
        createSymbolicLink(link, outsideSessionFile.toPath());

        // Use the checked File the same way FileStore.save() does
        try (FileOutputStream fos = new FileOutputStream(checked.getAbsolutePath())) {
            fos.write("session".getBytes(StandardCharsets.ISO_8859_1));
        }

        Assert.assertEquals("Session data was written outside the storage directory",
                0, outsideSessionFile.length());
        Assert.assertTrue("Session data was not written to the checked location",
                targetSessionFile.length() > 0);
    }


    /**
     * CVE-2022-23181: as above, but for a symbolic link to a directory in the
     * path of the session file and the deletion of the session file as
     * performed by FileStore.remove().
     */
    @Test
    public void testSymbolicLinkDirectoryReplacedAfterCheckRemove() throws Exception {
        File realDir = new File(storageDir, "real");
        Assert.assertTrue(realDir.mkdir());
        File targetSessionFile = new File(realDir, OUTSIDE_SESSION_ID + ".session");
        Assert.assertTrue(targetSessionFile.createNewFile());
        Path link = new File(storageDir, "dir").toPath();
        createSymbolicLink(link, realDir.toPath());

        // The link points inside the storage directory so the check passes
        File checked = checkedFile("dir" + File.separator + OUTSIDE_SESSION_ID);
        Assert.assertNotNull(checked);

        // A local attacker replaces the link after the check so it points to
        // the directory that contains the file to delete
        Files.delete(link);
        createSymbolicLink(link, base.toPath());

        // Delete using the checked File the same way FileStore.remove() does
        Assert.assertTrue(checked.delete());

        Assert.assertTrue("File outside the storage directory was removed",
                outsideSessionFile.isFile());
        Assert.assertFalse("Session file at the checked location was not removed",
                targetSessionFile.exists());

        // Remove the link to the parent directory before the clean-up
        Files.delete(link);
    }
}
