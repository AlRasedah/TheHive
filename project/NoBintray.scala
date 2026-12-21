import sbt.Keys._
import sbt._

/**
  * TH4-022: Bintray shut down in 2021. The ScalliGraph submodule (the public TheHive-Project
  * repository, not changed here) still adds dl.bintray.com as a resolver for the whole build; a
  * dead repository host that someone else could serve is a supply-chain risk. Every project drops it.
  */
object NoBintray extends AutoPlugin {
  override def trigger = allRequirements

  def isBintray(resolver: Resolver): Boolean = resolver.toString.toLowerCase.contains("bintray.com")

  override def projectSettings: Seq[Setting[_]] = Seq(resolvers ~= (_.filterNot(isBintray)))
}
