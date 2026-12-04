import java.io.PrintWriter;
import javax.servlet.http.*;
import org.springframework.web.util.HtmlUtils;

public class Pages {
  void direct(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    // ruleid: java-xss
    resp.getWriter().println("<h1>Hello " + req.getParameter("name") + "</h1>");
  }

  void viaLocal(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    PrintWriter out = resp.getWriter();
    String q = req.getQueryString();
    // ruleid: java-xss
    out.write("You searched for " + q);
  }

  void cookie(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    for (Cookie c : req.getCookies()) {
      // ruleid: java-xss
      resp.getWriter().format("<p>%s</p>", c.getValue());
    }
  }

  void escaped(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    String name = HtmlUtils.htmlEscape(req.getParameter("name"));
    // ok: java-xss
    resp.getWriter().println("<h1>Hello " + name + "</h1>");
  }

  void fileWriter(HttpServletRequest req) throws Exception {
    PrintWriter log = new PrintWriter("audit.log");
    // ok: java-xss
    log.println("search: " + req.getParameter("q"));
  }

  void asText(HttpServletRequest request, HttpServletResponse response) throws IOException {
    response.setContentType("text/plain; charset=utf-8");
    for (String line : find(request.getParameter("q"))) {
      // ok: java-xss
      response.getWriter().println(line);
    }
  }

  void asJson(HttpServletRequest request, HttpServletResponse response) throws IOException {
    response.setContentType("application/json");
    PrintWriter out = response.getWriter();
    // ok: java-xss
    out.println(request.getParameter("q"));
  }

  void asXml(HttpServletRequest request, HttpServletResponse response) throws IOException {
    response.setContentType("text/xml");
    // ruleid: java-xss
    response.getWriter().println(request.getParameter("q"));
  }
}
