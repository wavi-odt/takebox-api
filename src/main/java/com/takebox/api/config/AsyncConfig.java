package com.takebox.api.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;

/** Envio de emails fora do pedido (com threads virtuais, spring.threads.virtual.enabled). */
@Configuration
@EnableAsync
public class AsyncConfig {}
