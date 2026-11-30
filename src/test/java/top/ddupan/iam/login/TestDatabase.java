package top.ddupan.iam.login;

import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.jooq.SQLDialect;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.containers.JdbcDatabaseContainer;
import org.testcontainers.mysql.MySQLContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/** The disposable database tests run against: PostgreSQL, or MySQL with -PtestDatabase=mysql (build.gradle). */
public final class TestDatabase {
    public static final boolean MYSQL = "mysql".equals(System.getProperty("iam.test.database"));

    private TestDatabase() {}

    /** Not started. MySQL with the instant-preserving URL the deployment must use too (docs/webauthn.md). */
    public static JdbcDatabaseContainer<?> container() {
        if (MYSQL) {
            return new MySQLContainer(DockerImageName.parse("mysql:8.4.11"))
                .withUrlParam("preserveInstants", "true").withUrlParam("connectionTimeZone", "UTC")
                .withUrlParam("forceConnectionTimeZoneToSession", "true");
        }
        return new PostgreSQLContainer(DockerImageName.parse("postgres:18.6").asCompatibleSubstituteFor("postgres"));
    }

    public static SQLDialect dialect() { return MYSQL ? SQLDialect.MYSQL : SQLDialect.POSTGRES; }

    /** A started container's schema, migrated as the application does. */
    public static DataSource migrated(JdbcDatabaseContainer<?> database) {
        var source = new DriverManagerDataSource(database.getJdbcUrl(), database.getUsername(), database.getPassword());
        Flyway.configure().dataSource(source).locations("classpath:db/migration/" + (MYSQL ? "mysql" : "postgresql"))
            .load().migrate();
        return source;
    }
}
