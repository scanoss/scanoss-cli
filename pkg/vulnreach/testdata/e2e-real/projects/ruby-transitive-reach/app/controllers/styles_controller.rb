require "rails-html-sanitizer"
class StylesController
  def sanitize_style(css)
    s = Rails::Html::SafeListSanitizer.new
    s.sanitize_css(css)
  end
end
