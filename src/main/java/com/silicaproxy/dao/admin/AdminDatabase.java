/*
 * Copyright 2026 SilicaProxy Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.silicaproxy.dao.admin;

import com.silicaproxy.properties.AdminApiProperties;
import org.jspecify.annotations.NullMarked;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;

/**
 * JDBC access of the admin DAOs : same pool as the proxy, but every statement carries a timeout
 * (silicaproxy.admin-api.query-timeout-seconds) enforced by PostgreSQL. Not exposed as a JdbcClient
 * bean, which would replace the auto-configured one used by the decision path.
 */
@Component
@NullMarked
public class AdminDatabase {

    private final JdbcClient jdbc;

    public AdminDatabase(DataSource dataSource, AdminApiProperties properties) {
        JdbcTemplate template = new JdbcTemplate(dataSource);
        template.setQueryTimeout(properties.queryTimeoutSeconds());
        this.jdbc = JdbcClient.create(template);
    }

    public JdbcClient jdbc() {
        return jdbc;
    }
}
