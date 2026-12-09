package com.example.Face.API;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
// import org.springframework.web.bind.annotation.RequestParam;


@RestController
@RequestMapping("/api")
public class api {

    @GetMapping("/health")
    public Map<String, String> getMethodName() {
        return Map.of("status", "ok");
    }
    
}
