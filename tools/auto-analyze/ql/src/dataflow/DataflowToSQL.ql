/** Track dataflow from request parameters/body to SQL sinks (JDBC/MyBatis). */
import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.frameworks.spring.Web
import semmle.code.java.frameworks.mybatis.MyBatis
import semmle.code.java.security.SQL

class WebSource extends TaintTracking::SourceNode {
  WebSource() { exists(Parameter p | Web::isControllerParameter(p) and this.asExpr() = p.getAnAccess()) }
}

class SqlSink extends TaintTracking::SinkNode {
  SqlSink() {
    exists(SQL::SqlExecution se | this.asExpr() = se.getAArgument()) or
    exists(MyBatis::SqlExecution me | this.asExpr() = me.getAArgument())
  }
}

class Config extends TaintTracking::Configuration {
  Config() { this = "web-to-sql" }
  override predicate isSource(TaintTracking::SourceNode s) { s instanceof WebSource }
  override predicate isSink(TaintTracking::SinkNode s) { s instanceof SqlSink }
}

from Config cfg, TaintTracking::PathNode src, TaintTracking::PathNode sink
where cfg.hasFlowPath(src, sink)
select sink.getNode().getEnclosingCallable(),
  sink.getNode().getEnclosingCallable().getQualifiedName(),
  sink.getNode().getEnclosingCallable().getSignature(),
  src, sink


