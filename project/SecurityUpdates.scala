import sbt.Keys._
import sbt._

/**
  * TH4-017..019: patched versions of libraries that stay on the classpath, for every project (tests
  * and the packaged server alike). The ScalliGraph submodule sets older versions of some of them as
  * build-wide overrides; these replace them.
  *
  * jackson-databind stays on 2.12: jackson-module-scala 2.12 refuses 2.13. 2.12.7.1 has the
  * CVE-2022-42003 and CVE-2022-42004 fixes.
  *
  * logback 1.2.13 is set for the packaged server only (project thehive). With it on the test
  * classpath of the Cortex connector, its tests hang at start (the database start waits on the
  * cluster while the Cortex actor waits on the database); the server itself starts and runs with it.
  */
object SecurityUpdates extends AutoPlugin {
  override def trigger = allRequirements

  val modules: Seq[ModuleID] = Seq(
    "com.fasterxml.jackson.module" % "jackson-module-scala_2.12" % "2.12.7",
    "com.fasterxml.jackson.core"   % "jackson-databind"          % "2.12.7.1",
    "org.yaml"                     % "snakeyaml"                 % "1.33",
    "org.apache.commons"           % "commons-text"              % "1.10.0" // CVE-2022-42889 (Text4Shell)
  )

  val serverModules: Seq[ModuleID] = Seq(
    "ch.qos.logback" % "logback-classic" % "1.2.13", // CVE-2023-6378
    "ch.qos.logback" % "logback-core"    % "1.2.13"
  )

  private def key(m: ModuleID): (String, String) = (m.organization, m.name.stripSuffix("_2.12").stripSuffix("_2.13"))

  override def projectSettings: Seq[Setting[_]] =
    Seq(dependencyOverrides := {
      val wanted   = if (thisProject.value.id == "thehive") modules ++ serverModules else modules
      val replaced = wanted.map(key).toSet
      dependencyOverrides.value.filterNot(m => replaced.contains(key(m))) ++ wanted
    })
}
