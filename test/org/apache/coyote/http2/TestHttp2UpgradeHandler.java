/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

public class TestHttp2UpgradeHandler extends Http2TestBase {

    // https://bz.apache.org/bugzilla/show_bug.cgi?id=60970
    @Test
    public void testLargeHeader() throws Exception {
        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "large", new LargeHeaderServlet());
        ctxt.addServletMappingDecoded("/large", "large");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, "/large");
        writeFrame(frameHeader, headersPayload);

        // Headers
        parser.readFrame(true);
        parser.readFrame(true);
        // Body
        parser.readFrame(true);

        Assert.assertEquals(
                "3-HeadersStart\n" +
                "3-Header-[:status]-[200]\n" +
                "3-Header-[x-ignore]-[...]\n" +
                "3-Header-[content-type]-[text/plain;charset=UTF-8]\n" +
                "3-Header-[content-length]-[2]\n" +
                "3-Header-[date]-[Wed, 11 Nov 2015 19:18:42 GMT]\n" +
                "3-HeadersEnd\n" +
                "3-Body-2\n" +
                "3-EndOfStream\n", output.getTrace());
    }

    @Test
    public void testActiveConnectionCountAndClientTimeout() throws Exception {

        enableHttp2(2, false, 10000, 10000, 4000, 2000, 2000);

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataFramePayload = ByteBuffer.allocate(128);

        // Should be able to make more than 2 requests even if they timeout
        // since they should be removed from active connections once they
        // timeout
        for (int stream = 3; stream < 8; stream += 2) {
            // Don't write the body. Allow the read to timeout.
            buildPostRequest(frameHeader, headersPayload, false, dataFrameHeader, dataFramePayload, null, stream);
            writeFrame(frameHeader, headersPayload);

            // 500 response (triggered by IOException trying to read body that never arrived)
            parser.readFrame(true);
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith(
                    stream + "-HeadersStart\n" +
                    stream + "-Header-[:status]-[500]\n"));
            output.clearTrace();

            // reset frame
            parser.readFrame(true);
            Assert.assertEquals(stream + "-RST-[11]\n", output.getTrace());
            output.clearTrace();

            // Prepare buffers for re-use
            headersPayload.clear();
            dataFramePayload.clear();
        }
    }


    /*
     * Streams that are reset because of excessive (trailer) headers must be
     * removed from the active streams else, once maxConcurrentStreams streams
     * have been reset, every new stream is refused and the connection never
     * uses the keep-alive timeout.
     */
    @Test
    public void testActiveConnectionCountAndExcessiveTrailerHeaders() throws Exception {
        enableHttp2(1);

        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        // Any trailer header is too many
        http2Protocol.setMaxTrailerCount(0);
        // Disable overhead protection for window update as it breaks some tests
        http2Protocol.setOverheadWindowUpdateThreshold(0);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(1);

        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataPayload = ByteBuffer.allocate(256);
        byte[] trailerFrameHeader = new byte[9];
        ByteBuffer trailerPayload = ByteBuffer.allocate(256);

        for (int stream = 3; stream < 8; stream += 2) {
            buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                    null, trailerFrameHeader, trailerPayload, stream);

            writeFrame(headersFrameHeader, headersPayload);
            writeFrame(dataFrameHeader, dataPayload);
            writeFrame(trailerFrameHeader, trailerPayload);

            String trace;
            do {
                trace = readFrameForStream(stream);
                // Async I/O can sometimes result in a stream closed reset
                // before the enhance your calm reset
            } while (trace.contains("WindowSize") || trace.equals(stream + "-RST-[5]\n"));

            // A refused stream (RST-[7]) means the earlier, reset, streams are
            // still counted as active
            Assert.assertEquals(stream + "-RST-[11]\n", trace);

            // Prepare buffers for re-use
            headersPayload.clear();
            dataPayload.clear();
            trailerPayload.clear();
        }
    }


    /*
     * A stream that is reset because of excessive headers in its initial
     * HEADERS frame must be removed from the active streams exactly once, else
     * the count of active streams is too low and more than
     * maxConcurrentStreams streams are permitted.
     */
    @Test
    public void testActiveConnectionCountAndExcessiveHeaders() throws Exception {
        enableHttp2(1);

        http2Protocol.setMaxHeaderCount(10);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(1);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(1024);

        List<Header> headers = new ArrayList<>();
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "http"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", "localhost:" + getPort()));
        for (int i = 0; i < 20; i++) {
            headers.add(new Header("x-tomcattest" + i, "value"));
        }
        buildGetRequest(frameHeader, headersPayload, null, headers, 3);
        writeFrame(frameHeader, headersPayload);

        Assert.assertEquals("3-RST-[11]\n", readFrameForStream(3));

        doTestMaxConcurrentStreamsEnforced(5, 7);
    }


    /*
     * A stream that is created by a PRIORITY frame before its HEADERS frame
     * must still be counted as active.
     */
    @Test
    public void testActiveConnectionCountAfterPriority() throws Exception {
        enableHttp2(1);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(1);

        sendPriority(3, 0, 15);

        doTestMaxConcurrentStreamsEnforced(3, 5);
    }


    private void doTestMaxConcurrentStreamsEnforced(int activeStream, int refusedStream)
            throws Exception {
        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataFramePayload = ByteBuffer.allocate(128);

        // Don't write the body so the stream remains active
        buildPostRequest(frameHeader, headersPayload, false, dataFrameHeader, dataFramePayload,
                null, activeStream);
        writeFrame(frameHeader, headersPayload);

        headersPayload.clear();
        dataFramePayload.clear();

        // Only one stream may be active so this one must be refused
        buildPostRequest(frameHeader, headersPayload, false, dataFrameHeader, dataFramePayload,
                null, refusedStream);
        writeFrame(frameHeader, headersPayload);

        Assert.assertEquals(refusedStream + "-RST-[7]\n", readFrameForStream(refusedStream));
    }


    private String readFrameForStream(int streamId) throws Exception {
        String prefix = streamId + "-";
        // Frames for other streams or the connection may arrive first
        for (int i = 0; i < 100; i++) {
            output.clearTrace();
            parser.readFrame(true);
            String trace = output.getTrace();
            if (trace.startsWith(prefix)) {
                return trace;
            }
        }
        Assert.fail("No frame received for stream [" + streamId + "]");
        return null;
    }
}
