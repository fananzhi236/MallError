/** Build call edges from controller methods into services/repositories. */
import java
import semmle.code.java.dispatch
import semmle.code.java.frameworks.spring.Spring

class ApiEndpoint extends Method {
  ApiEndpoint() { exists(SpringRequestMapping rm | rm.getTarget() = this) }
}

from ApiEndpoint src, MethodAccess call, Method tgt
where call.getMethod() = tgt and call.getEnclosingCallable() = src
select src, src.getQualifiedName(), src.getSignature(),
       tgt.getQualifiedName(), tgt.getSignature(),
       call.getLocation().getFile().getRelativePath(), call.getLocation().getStartLine()


