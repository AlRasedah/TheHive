package org.thp.thehive

import org.specs2.mutable.Specification

/** TH4-017..020: a backend whose libraries are not packaged stops the start with a message. */
class TheHiveModuleBackendTest extends Specification {
  "The backend check" should {
    "refuse a required backend whose library is missing, with a message saying why" in {
      TheHiveModule.requireBackend(required = true, "org.example.NoSuchStoreManager", "Storage provider hdfs") must throwA[RuntimeException](
        "not available in this build"
      )
    }
    "accept a backend whose library is there, and one that is not used" in {
      TheHiveModule.requireBackend(required = true, "java.lang.String", "x") must not(throwA[Throwable])
      TheHiveModule.requireBackend(required = false, "org.example.NoSuchStoreManager", "x") must not(throwA[Throwable])
    }
  }
}
