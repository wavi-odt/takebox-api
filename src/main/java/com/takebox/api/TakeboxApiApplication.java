package com.takebox.api;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class TakeboxApiApplication {

    public static void main(String[] args) {
        SpringApplication.run(TakeboxApiApplication.class, args);
    }
}
