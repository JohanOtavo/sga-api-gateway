package edu.sga.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class IdentityAuthorizationFilterTest {
    @Test
    void mapsTeacherAndStudentScopesAndDefaultsToAdmin() {
        assertEquals("DOCENTE", IdentityAuthorizationFilter.expectedRole("/v1/academic/teacher/courses"));
        assertEquals("ESTUDIANTE", IdentityAuthorizationFilter.expectedRole("/v1/academic/student/grades"));
        assertEquals("ADMINISTRADOR", IdentityAuthorizationFilter.expectedRole("/v1/academic/courses"));
        assertEquals("ADMINISTRADOR", IdentityAuthorizationFilter.expectedRole("/v1/people"));
    }
}
