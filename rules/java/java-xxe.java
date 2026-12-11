import java.io.StringReader;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import org.w3c.dom.Document;

class CommentsCache {
  Object parseXml(String xml, boolean securityEnabled) throws Exception {
    var xif = XMLInputFactory.newInstance();
    if (securityEnabled) {
      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
    }
    // ruleid: java-xxe
    XMLStreamReader xsr = xif.createXMLStreamReader(new StringReader(xml));
    return xsr;
  }

  Document dom(String xml) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    // ruleid: java-xxe
    DocumentBuilder db = dbf.newDocumentBuilder();
    return db.parse(new org.xml.sax.InputSource(new StringReader(xml)));
  }

  void sax(java.io.InputStream in) throws Exception {
    SAXParserFactory spf = SAXParserFactory.newInstance();
    // ruleid: java-xxe
    spf.newSAXParser().parse(in, new org.xml.sax.helpers.DefaultHandler());
  }

  // --- safe ---

  Object stax(String xml) throws Exception {
    XMLInputFactory xif = XMLInputFactory.newInstance();
    xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    // ok: java-xxe
    return xif.createXMLStreamReader(new StringReader(xml));
  }

  Document domSafe(String xml) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    // ok: java-xxe
    DocumentBuilder db = dbf.newDocumentBuilder();
    return db.parse(new org.xml.sax.InputSource(new StringReader(xml)));
  }

  void saxSafe(java.io.InputStream in) throws Exception {
    SAXParserFactory spf = SAXParserFactory.newInstance();
    spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
    // ok: java-xxe
    spf.newSAXParser().parse(in, new org.xml.sax.helpers.DefaultHandler());
  }

  // Jenkins Symbol.java: secure processing set explicitly.
  Document symbol(String markup) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    // ok: java-xxe
    DocumentBuilder db = dbf.newDocumentBuilder();
    return db.parse(new java.io.ByteArrayInputStream(markup.getBytes()));
  }
}
