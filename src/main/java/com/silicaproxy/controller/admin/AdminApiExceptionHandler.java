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

package com.silicaproxy.controller.admin;

import com.silicaproxy.controller.WebhookRetryController;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

import java.sql.SQLException;

/**
 * Errors of the admin API and of the webhook retry : a query cancelled by its timeout (silicaproxy.admin-api.query-timeout-seconds) is
 * answered 503 with a hint, and an explicit status (404) is kept, rather than the generic 500.
 */
@RestControllerAdvice(basePackageClasses = AdminApiExceptionHandler.class, assignableTypes = WebhookRetryController.class)
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AdminApiExceptionHandler {

    // PostgreSQL : query_canceled, raised when the statement timeout cancels a query.
    private static final String QUERY_CANCELED = "57014";

    // The global handler turns any other exception into a 500 : an explicit 404 (unknown decision...)
    // must keep its status.
    @ExceptionHandler(ResponseStatusException.class)
    public ProblemDetail responseStatus(ResponseStatusException e) {
        return ProblemDetail.forStatusAndDetail(e.getStatusCode(), e.getReason() == null ? "" : e.getReason());
    }

    @ExceptionHandler(DataAccessException.class)
    public ProblemDetail dataAccess(DataAccessException e, HttpMethod method) {
        if (e instanceof QueryTimeoutException || isQueryCanceled(e)) {
            return ProblemDetail.forStatusAndDetail(HttpStatus.SERVICE_UNAVAILABLE,
                    HttpMethod.GET.equals(method)
                            ? "The query took too long and was cancelled: narrow the time window or the filters"
                            : "The update took too long and was cancelled: nothing was changed, try again later");
        }
        throw e;
    }

    private static boolean isQueryCanceled(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SQLException sql && QUERY_CANCELED.equals(sql.getSQLState())) {
                return true;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }
}
