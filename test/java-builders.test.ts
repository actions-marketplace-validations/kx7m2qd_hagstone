import { describe, expect, it } from "vitest";
import { declaredStringMethods, literalOnlyBuilders } from "../src/engines/java-builders.js";
import { builderSanitizer, newTypeInfo } from "../src/engines/java-xfile.js";

const names = (text: string) => literalOnlyBuilders([{ text }]).map((b) => b.method).sort();

describe("Java methods that build a String only from fixed text", () => {
  it("accepts a query builder that binds values as parameters", () => {
    const text = `
class AuditQueryBuilder {
    private static final String BASE = "SELECT * FROM eg_audit_logs ";
    public String getAuditLogQuery(AuditLogSearchCriteria criteria, List<Object> preparedStmtList) {
        StringBuilder query = new StringBuilder(BASE);
        if (!ObjectUtils.isEmpty(criteria.getTenantId())) {
            addClauseIfRequired(query, preparedStmtList);
            query.append(" tenantid = ? ");
            preparedStmtList.add(criteria.getTenantId());
        }
        if (criteria.getIds() != null) {
            query.append(" id IN (").append(QueryUtil.createQuery(criteria.getIds().size())).append(")");
            preparedStmtList.addAll(criteria.getIds());
        }
        String ph = placeholders(criteria.getIds());
        query.append(ph);
        query.append(" OFFSET ? ");
        return query.toString();
    }
    private void addClauseIfRequired(StringBuilder query, List<Object> list) {
        if (list.isEmpty()) query.append(" WHERE ");
        else query.append(" AND ");
    }
    private String placeholders(List<String> ids) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < ids.size(); i++) b.append(i == 0 ? "?" : ",?");
        return b.toString();
    }
}`;
    expect(names(text)).toEqual(["getAuditLogQuery", "placeholders"]);
  });

  it("rejects builders where a value reaches the text", () => {
    const cases = [
      `query.append(" ORDER BY ").append(criteria.getSortBy());`,
      `query.append(" ORDER BY " + criteria.getSortBy());`,
      `String col = criteria.getSortBy(); query.append(col);`,
      `query.append(String.format(" LIMIT %s", criteria.getLimit()));`,
      `criteria.getIds().forEach(id -> query.append(id));`,
      `Helper.addSort(query, criteria);`,
      `for (String id : criteria.getIds()) { query.append(id); }`,
    ];
    for (const body of cases) {
      const text = `class Q { public String build(Criteria criteria, List<Object> params) { StringBuilder query = new StringBuilder(""); ${body} return query.toString(); } }`;
      expect(names(text), body).toEqual([]);
    }
    expect(names(`class Q { public String echo(String s) { return s; } }`)).toEqual([]);
    expect(names(`class Q { public String sql(String t) { return "DELETE FROM " + t; } }`)).toEqual([]);
  });
});

describe("builder sanitizer names", () => {
  const safe = `class SafeQB { public String getQuery(Criteria c, List<Object> p) { p.add(c.getId()); return "SELECT * FROM t WHERE id = ?"; } }`;
  const unsafe = `class UnsafeQB { public String getQuery(Criteria c, List<Object> p) { return "SELECT * FROM " + c.getTable(); } }`;
  const other = `class OtherQB { public String getCount(Criteria c, List<Object> p) { return "SELECT count(*) FROM t"; } }`;

  it("drops a method name that an unproven class also declares", () => {
    const files = [{ text: safe }, { text: unsafe }, { text: other }];
    const yml = builderSanitizer(literalOnlyBuilders(files), newTypeInfo(), declaredStringMethods(files));
    expect(yml).toContain("^(getCount)$");
    expect(yml).not.toContain("getQuery");
    expect(yml).not.toContain("SafeQB");
  });

  it("returns nothing when every proven name is shadowed", () => {
    const files = [{ text: safe }, { text: unsafe }];
    expect(builderSanitizer(literalOnlyBuilders(files), newTypeInfo(), declaredStringMethods(files))).toBe("");
  });
});
