// A test-side SQL runner for the stock mendelson OFTP2 peer: it reads SQL
// statements (one per line, '#' comments) from standard input and runs them
// over JDBC against the product's own embedded HSQLDB, printing result rows
// tab-separated. The product itself is not modified; this only changes its
// configuration rows the way its own client would.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.Statement;

public final class FreightctlPeerSql {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: FreightctlPeerSql <jdbc-url> < statements.sql");
            System.exit(2);
        }
        Class.forName("org.hsqldb.jdbc.JDBCDriver");
        try (Connection c = DriverManager.getConnection(args[0], "sa", "oftp2dbadmin");
             BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            c.setAutoCommit(false);
            for (String line; (line = in.readLine()) != null; ) {
                String sql = line.strip();
                if (sql.isEmpty() || sql.startsWith("#")) {
                    continue;
                }
                try (Statement s = c.createStatement()) {
                    if (s.execute(sql)) {
                        try (ResultSet r = s.getResultSet()) {
                            ResultSetMetaData m = r.getMetaData();
                            while (r.next()) {
                                StringBuilder row = new StringBuilder();
                                for (int i = 1; i <= m.getColumnCount(); i++) {
                                    if (i > 1) row.append('\t');
                                    row.append(m.getColumnLabel(i).toLowerCase()).append('=').append(r.getString(i));
                                }
                                System.out.println(row);
                            }
                        }
                    } else {
                        System.out.println("updated " + s.getUpdateCount());
                    }
                }
            }
            c.commit();
        }
    }
}
