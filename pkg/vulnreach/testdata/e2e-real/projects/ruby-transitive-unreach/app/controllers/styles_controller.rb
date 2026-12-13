require "rails-html-sanitizer"
class StylesController
  def strip_all(html)
    s = Rails::Html::FullSanitizer.new
    s.sanitize(html)
  end
end
