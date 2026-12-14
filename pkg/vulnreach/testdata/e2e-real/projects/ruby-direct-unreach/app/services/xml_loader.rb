require "rexml/text"
class XmlLoader
  def clean(text)
    REXML::Text.normalize(text)
  end
end
