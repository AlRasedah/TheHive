import sbt._

/**
  * TH4-017..020: libraries left out of the packaged server (bin/thehive, lib/).
  *
  * They come with storage backends this build does not run: HDFS attachment storage (hadoop-client
  * brings Jetty, ZooKeeper, nimbus-jose-jwt, json-smart, commons-configuration2, jackson-mapper-asl
  * and commons-compress), the Cassandra database backend (janusgraph-cql and the DataStax driver),
  * the remote Gremlin server client (netty 4.0, end of life) and the Groovy console (gremlin-groovy,
  * Groovy), plus c3p0, which Quartz loads only for a JDBC job store (TheHive keeps its jobs in
  * memory). Most of the known vulnerabilities of the old image were in these.
  *
  * What still works: the BerkeleyDB or in-memory database with Lucene or Elasticsearch indexes,
  * and local or S3 attachment storage. storage.provider = hdfs and db.janusgraph.storage.backend =
  * cql stop the start with a message.
  *
  * Only the packaged server is concerned: the libraries stay on the compile and test classpaths of
  * the other projects. Set THEHIVE_FULL_BACKENDS=1 when running sbt to package them again.
  */
object UnusedBackends {
  val enabled: Boolean = !sys.env.contains("THEHIVE_FULL_BACKENDS")

  val rules: Seq[ExclusionRule] = Seq(
    ExclusionRule("org.apache.hadoop"),
    ExclusionRule("org.apache.hadoop.thirdparty"),
    ExclusionRule("org.apache.zookeeper"),
    ExclusionRule("org.eclipse.jetty"),
    ExclusionRule("org.eclipse.jetty.websocket"),
    ExclusionRule("com.nimbusds"),
    ExclusionRule("net.minidev"),
    ExclusionRule("org.codehaus.jackson"),
    ExclusionRule("com.sun.jersey"),
    ExclusionRule("org.apache.avro"),
    ExclusionRule("org.janusgraph", "janusgraph-cql"),
    ExclusionRule("com.datastax.cassandra"),
    ExclusionRule("io.netty"),
    ExclusionRule("org.apache.tinkerpop", "gremlin-groovy"),
    ExclusionRule("org.codehaus.groovy"),
    ExclusionRule("com.mchange"),
    ExclusionRule("org.yaml", "snakeyaml")
  )

  def exclusions: Seq[ExclusionRule] = if (enabled) rules else Nil
}
