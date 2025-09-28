/** Identify security annotations and validations near controller handlers. */
import java
import semmle.code.java.frameworks.spring.SpringSecurity
import semmle.code.java.frameworks.spring.Validation
import semmle.code.java.frameworks.spring.Spring

class ApiEndpoint extends Method { ApiEndpoint() { exists(SpringRequestMapping rm | rm.getTarget() = this) } }

from ApiEndpoint m, Annotation a
where a.getAnnotatedElement() = m and
  (
    a.getType().hasQualifiedName("org.springframework.security.access.prepost", "PreAuthorize") or
    a.getType().hasQualifiedName("org.springframework.security.access.annotation", "Secured")
  )
select m, m.getQualifiedName(), m.getSignature(), "auth-annotation", a.toString(), a.getLocation().getFile().getRelativePath(), a.getLocation().getStartLine()

union

from ApiEndpoint m, Parameter p, Annotation a
where p.getDeclaringCallable() = m and a.getAnnotatedElement() = p and Validation::isConstraintAnnotation(a)
select m, m.getQualifiedName(), m.getSignature(), "validation", a.toString(), a.getLocation().getFile().getRelativePath(), a.getLocation().getStartLine()


