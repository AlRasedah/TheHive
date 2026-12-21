package org.thp.thehive.connector.wazuh.services

import com.typesafe.config.ConfigFactory
import org.specs2.mutable.Specification
import play.api.libs.json._

/** TH4-015: what an analyst may send to an active response script. */
class ActiveResponseInputTest extends Specification {

  def command(json: JsObject): JsResult[ActiveResponseCommand] = json.validate[ActiveResponseCommand]

  val block: ActiveResponseCommand   = ActiveResponseCommand("firewall-drop", "Block", "!firewall-drop", Some("srcip"), None, Nil, Nil)
  val disable: ActiveResponseCommand = ActiveResponseCommand("disable-account", "Disable", "!disable-account", Some("dstuser"), None, Nil, Nil)
  val quarantine: ActiveResponseCommand =
    ActiveResponseCommand("quarantine", "Quarantine", "!quarantine", Some("hash"), None, Nil, Seq("--fixed"), Seq("--ttl=[0-9]{1,5}", "--reason=[a-z-]{1,32}"))

  "Active response input" should {
    "refuse arguments from the request unless the catalog allows them" in {
      ActiveResponseInput.checkArguments(block, Nil) must beSuccessfulTry(Seq.empty[String])
      ActiveResponseInput.checkArguments(block, Seq("-x")) must beFailedTry
      ActiveResponseInput.checkArguments(quarantine, Seq("--ttl=600", "--reason=phishing")) must beSuccessfulTry
      ActiveResponseInput.checkArguments(quarantine, Seq("--ttl=600;id")) must beFailedTry
      ActiveResponseInput.checkArguments(quarantine, Seq("--other=1")) must beFailedTry
      ActiveResponseInput.checkArguments(quarantine, Seq("--reason=a b")) must beFailedTry
      ActiveResponseInput.checkArguments(quarantine, Seq.fill(17)("--ttl=1")) must beFailedTry
    }

    "never let a pattern match a shell character" in {
      val loose = quarantine.copy(allowedArguments = Seq(".*"))
      Seq("$(id)", "`id`", "a;b", "a|b", "a&b", "a b", "a\nb", "'a'", "\"a\"", "a>b", "")
        .map(a => ActiveResponseInput.checkArguments(loose, Seq(a)).isFailure) must contain(beTrue).foreach
      ActiveResponseInput.checkArguments(loose, Seq("--ttl=1", "/var/x.log", "a@b:c,d%e+f")) must beSuccessfulTry
    }

    "accept only script names as custom commands" in {
      ActiveResponseInput.findCommand(Seq(block), allowCustomCommand = false, "!custom") must beFailedTry
      ActiveResponseInput.findCommand(Seq(block), allowCustomCommand = true, "!custom-block.sh") must beSuccessfulTry
      ActiveResponseInput.findCommand(Seq(block), allowCustomCommand = true, "firewall-drop") must beSuccessfulTry(block)
      Seq("!../../bin/sh", "!/bin/sh", "!a/b", "!.hidden", "!-rf", "!a b", "!a;id", "", "!", "!a..b")
        .map(c => ActiveResponseInput.findCommand(Nil, allowCustomCommand = true, c).isFailure) must contain(beTrue).foreach
    }

    "refuse a value that looks like an option" in {
      ActiveResponseInput.checkValue(disable, Some("jdoe")) must beSuccessfulTry(Some("dstuser" -> "jdoe"))
      ActiveResponseInput.checkValue(disable, Some("CORP\\jdoe")) must beSuccessfulTry
      ActiveResponseInput.checkValue(disable, Some("WS01$")) must beSuccessfulTry
      ActiveResponseInput.checkValue(disable, Some("John Doe")) must beSuccessfulTry
      Seq("-aroot", "--help", " jdoe", "jdoe;id", "jdoe\nroot", "j'doe")
        .map(u => ActiveResponseInput.checkValue(disable, Some(u)).isFailure) must contain(beTrue).foreach
      ActiveResponseInput.checkValue(block, Some("203.0.113.7")) must beSuccessfulTry
      ActiveResponseInput.checkValue(block, Some("-1.2.3.4")) must beFailedTry
      ActiveResponseInput.checkValue(quarantine, Some("44d88612fea8a8f36de82e1278abb02f")) must beSuccessfulTry
      ActiveResponseInput.checkValue(quarantine, Some("--delete")) must beFailedTry
      ActiveResponseInput.checkValue(quarantine, Some("a b")) must beFailedTry
      ActiveResponseInput.checkValue(quarantine, None) must beFailedTry
    }

    "accept Wazuh 4 agent IDs and Wazuh 5 agent UUIDs only (TH4-016)" in {
      Seq("001", "1234", "12345678", "0f8fad5b-d9cb-469f-a165-70867728950e").map(ActiveResponseInput.validAgentId) must contain(beTrue).foreach
      Seq("01", "123456789", "abc", "0f8fad5b-d9cb-469f-a165", "0f8fad5b-d9cb-469f-a165-70867728950e;id", "../001", "001 ", "")
        .map(ActiveResponseInput.validAgentId) must contain(beFalse).foreach
      val request = Json.obj("command" -> "firewall-drop", "agents" -> Seq(" 0F8FAD5B-D9CB-469F-A165-70867728950E ")).as[ActiveResponseRequest]
      request.agents must equalTo(Seq("0f8fad5b-d9cb-469f-a165-70867728950e"))
    }

    "refuse a catalog entry that is not a script name, an alert field or plain arguments" in {
      command(Json.obj("name" -> "x", "command" -> "!../../bin/sh")).isError must beTrue
      command(Json.obj("name" -> "x", "command" -> "!x", "parameter" -> "src ip")).isError must beTrue
      command(Json.obj("name" -> "x", "command" -> "!x", "arguments" -> Seq("a;b"))).isError must beTrue
      command(Json.obj("name" -> "x", "command" -> "!x", "allowedArguments" -> Seq("[a-"))).isError must beTrue
      command(Json.obj("name" -> "a b")).isError must beTrue
      command(Json.obj("name" -> "x", "command" -> "!x.exe", "parameter" -> "none", "arguments" -> Seq("-t", "600")))
        .map(c => (c.command, c.parameter, c.arguments, c.allowedArguments)) must beEqualTo(JsSuccess(("!x.exe", None, Seq("-t", "600"), Nil)))
    }

    "read the default catalog" in {
      val conf     = ConfigFactory.load().getConfig("wazuh.activeResponse")
      val catalog  = Json.parse(conf.getValue("commands").render(com.typesafe.config.ConfigRenderOptions.concise()))
      val commands = catalog.validate[Seq[ActiveResponseCommand]]
      commands.isSuccess must beTrue
      commands.get.map(_.name) must contain(allOf("firewall-drop", "netsh", "disable-account", "restart-wazuh"))
      commands.get.flatMap(_.allowedArguments) must beEmpty
      conf.getBoolean("allowCustomCommand") must beFalse
    }
  }
}
