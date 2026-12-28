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


package com.silicaproxy.config;

import org.jspecify.annotations.NullMarked;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
@NullMarked
public class WebMvcConfig implements WebMvcConfigurer {

    private final ApiKeyInterceptor apiKeyInterceptor;
    private final AdminApiConcurrencyInterceptor adminApiConcurrencyInterceptor;

    public WebMvcConfig(ApiKeyInterceptor apiKeyInterceptor, AdminApiConcurrencyInterceptor adminApiConcurrencyInterceptor) {
        this.apiKeyInterceptor = apiKeyInterceptor;
        this.adminApiConcurrencyInterceptor = adminApiConcurrencyInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        // Order matters : the key is checked first, so an unauthenticated request never takes an admin slot.
        registry.addInterceptor(apiKeyInterceptor);
        registry.addInterceptor(adminApiConcurrencyInterceptor).addPathPatterns("/api/admin/**", "/api/webhooks/**");
    }
}
