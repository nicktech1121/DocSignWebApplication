package com.docsign.web.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    private final SetupGuardInterceptor setupGuard;

    public WebMvcConfig(SetupGuardInterceptor setupGuard) {
        this.setupGuard = setupGuard;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(setupGuard).addPathPatterns("/sign", "/sign/**", "/journal", "/journal/**", "/admin/**");
    }
}
