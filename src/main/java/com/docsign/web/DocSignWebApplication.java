package com.docsign.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class DocSignWebApplication {
    public static void main(String[] args) {
        SpringApplication.run(DocSignWebApplication.class, args);
    }
}
