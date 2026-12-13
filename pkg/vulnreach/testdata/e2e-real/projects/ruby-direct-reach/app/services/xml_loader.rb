require "rexml/document"
class XmlLoader
  def parse(raw)
    REXML::Document.new(raw)
  end
end
