/**
 * Extract HTTP API endpoints annotated by Spring MVC annotations.
 */
import java
import semmle.code.java.dataflow.FlowSources
import semmle.code.java.frameworks.spring.Spring

class ApiEndpoint extends Method {
  ApiEndpoint() {
    this.hasQualifiedName(_, _, _)
    and exists(SpringRequestMapping rm | rm.getTarget() = this)
  }

  string getHttpMethod() {
    result = any(SpringRequestMapping rm | rm.getTarget() = this).getHttpMethod().toString()
  }

  string getPath() {
    result = any(SpringRequestMapping rm | rm.getTarget() = this).getPath()
  }
}

from ApiEndpoint m, Class c
where m.getDeclaringType() = c
select
  m,
  m.getQualifiedName(),
  m.getSignature(),
  m.getHttpMethod(),
  m.getPath(),
  c.getQualifiedName()


