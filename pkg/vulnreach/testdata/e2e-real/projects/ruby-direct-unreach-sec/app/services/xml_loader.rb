require "rexml/security"
class XmlLoader
  def limit
    REXML::Security.entity_expansion_limit
  end
end
