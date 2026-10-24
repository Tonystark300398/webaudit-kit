class SecurityScanner
  require 'httparty'
  require 'uri'

  def initialize(url)
    @url = url
  end

  def scan
    normalized_url = normalize_url(@url)
    return error_response("Cannot access website!") unless normalized_url

    status_result = check_status(normalized_url)
    https_check = check_https(normalized_url)
    headers = check_headers(normalized_url)
    dirs = check_directory_listing(normalized_url)
    server = check_server_version(normalized_url)

    score, total_points, achieved_points = calculate_security_score(
      https_check, headers, dirs, server
    )

    recommendations = generate_recommendations(
      https_check, headers, dirs, server
    )

    warnings = generate_warnings(
      https_check, headers, dirs, server
    )

    security_checks = {
      https: https_check,
      hsts: !headers['Strict-Transport-Security'].nil?,
      xframe: !headers['X-Frame-Options'].nil?,
      xcontent: !headers['X-Content-Type-Options'].nil?,
      csp: !headers['Content-Security-Policy'].nil?,
      directory: dirs.empty?,
      server: server.nil? || server.empty?
    }

    {
      url: normalized_url,
      online: status_result[:online],
      http_code: status_result[:http_code],
      response_time: status_result[:response_time_ms],
      https: https_check,
      headers: headers || {},
      directory_listing: dirs || [],
      server: server,
      score: score,
      total_points: total_points,
      achieved_points: achieved_points,
      security_checks: security_checks,
      recommendations: recommendations,
      warnings: warnings,
      timestamp: Time.now.strftime('%H:%M:%S %d/%m/%Y')
    }
  end

  private

  def normalize_url(domain)
    domain = domain.strip.downcase
    tests = []

    if domain.start_with?('http://', 'https://')
      tests << domain
      tests << "#{domain}/" unless domain.end_with?('/')
    else
      variations = [domain]
      variations << "www.#{domain}" unless domain.start_with?('www.')

      variations.each do |var|
        tests << "http://#{var}"
        tests << "http://#{var}/"
        tests << "https://#{var}"
        tests << "https://#{var}/"
      end
    end

    tests.each do |test_url|
      begin
        response = HTTParty.get(
          test_url,
          timeout: 8,
          follow_redirects: true,
          headers: { 'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' }
        )
        return response.request.last_uri.to_s
      rescue HTTParty::Error => e
        if e.is_a?(Net::HTTPFatalError) && test_url.start_with?('https://')
          http_url = test_url.sub('https://', 'http://', 1)
          begin
            response = HTTParty.get(http_url, timeout: 8, follow_redirects: true)
            return response.request.last_uri.to_s
          rescue
            next
          end
        end
      rescue StandardError
        next
      end
    end

    nil
  end

  def check_status(url)
    start_time = Time.now
    result = {
      url: url,
      online: false,
      http_code: 0,
      response_time_ms: 0
    }

    begin
      response = HTTParty.get(url, timeout: 10, follow_redirects: true)
      end_time = Time.now

      result[:url] = response.request.last_uri.to_s
      result[:online] = true
      result[:http_code] = response.code
      result[:response_time_ms] = ((end_time - start_time) * 1000).round(2)
    rescue Net::OpenTimeout, Net::ReadTimeout
      result[:online] = false
      result[:http_code] = 0
    rescue Net::HTTPError, SocketError
      result[:online] = false
      result[:http_code] = 0
    rescue StandardError
      result[:online] = false
      result[:http_code] = 0
    end

    result
  end

  def check_https(url)
    begin
      parsed = URI.parse(url)
      domain = parsed.host
      https_url = "https://#{domain}"
      response = HTTParty.get(https_url, timeout: 5, follow_redirects: true)
      final_url = response.request.last_uri.to_s
      final_url.start_with?('https://')
    rescue StandardError
      false
    end
  end

  def check_headers(url)
    begin
      response = HTTParty.get(url, timeout: 5)
      response.headers
    rescue StandardError
      {}
    end
  end

  def check_directory_listing(url, paths = nil)
    paths ||= ['/admin/', '/uploads/', '/backup/', '/images/', '/static/',
              '/assets/', '/data/', '/files/', '/tmp/', '/log/', '/config/']

    exposed_dirs = []

    paths.each do |path|
      full_url = URI.join(url, path).to_s
      begin
        response = HTTParty.get(full_url, timeout: 3, follow_redirects: false)
        if response.code == 200
          content = response.body.downcase

          directory_indicators = [
            '<title>index of',
            '<title>directory listing for',
            'parent directory',
            'name</a>',
            'last modified</a>',
            'size</a>',
            'description</a>',
            '<a href="?',
            'to parent directory',
            '[to parent directory]',
            'directory listing',
            'indexes.htm'
          ]

          is_directory_listing = directory_indicators.any? { |indicator| content.include?(indicator) }
          is_normal_page = content.include?('<html') && content.include?('<body') && content.length > 1000

          exposed_dirs << full_url if is_directory_listing && !is_normal_page
        end
      rescue StandardError
        next
      end
    end

    exposed_dirs
  end

  def check_server_version(url)
    begin
      response = HTTParty.get(url, timeout: 5, follow_redirects: true)
      response.headers['Server'] || 'Not detected'
    rescue StandardError
      nil
    end
  end

  def calculate_security_score(https_check, headers, dirs, server)
    total_points = 0
    achieved_points = 0

    # HTTPS (30 points)
    total_points += 30
    achieved_points += 30 if https_check

    # Security Headers (40 points - 10 points/header)
    total_points += 40
    header_points = 0
    if headers
      important_headers = ['Strict-Transport-Security', 'X-Frame-Options',
                          'X-Content-Type-Options', 'Content-Security-Policy']

      important_headers.each do |header|
        header_points += 10 if headers[header]
      end
    end
    achieved_points += header_points

    # No Directory Listing (15 points)
    total_points += 15
    achieved_points += 15 if dirs.empty?

    # Server Version Hidden (15 points)
    total_points += 15
    if server.nil? || server.empty? || server.downcase == 'none' || server.downcase == 'undefined' || server.downcase == 'unknown'
      achieved_points += 15
    elsif server.include?('/')
      achieved_points += 5
    else
      achieved_points += 10
    end

    score_percent = total_points > 0 ? ((achieved_points.to_f / total_points) * 100).round(1) : 0

    [score_percent, total_points, achieved_points]
  end

  def generate_recommendations(https_check, headers, dirs, server)
    recommendations = []

    recommendations << '- Set up HTTPS (SSL Certificate)' unless https_check

    if headers
      missing = headers.select { |_, v| v.nil? }
      missing.each do |header, _|
        case header
        when 'Strict-Transport-Security'
          recommendations << "- Add header: #{header} (protect HTTPS redirect)"
        when 'Content-Security-Policy'
          recommendations << "- Add header: #{header} (prevent XSS)"
        else
          recommendations << "- Add header: #{header}"
        end
      end
    end

    recommendations << '- Disable Directory Listing in server config' unless dirs.empty?

    if server && server.include?('/')
      recommendations << '- Hide server version in configuration'
    end

    recommendations
  end

  def generate_warnings(https_check, headers, dirs, server)
    warnings = []

    warnings << '- Not using HTTPS — Data transmitted unencrypted.' unless https_check

    if headers
      headers.each do |key, value|
        warnings << "- Missing Security Header: #{key}" if value.nil?
      end
    end

    warnings << '- Directory Listing enabled — Exposes directory structure and sensitive files.' unless dirs.empty?

    warnings << "- Server version exposed (#{server}) — Vulnerable to CVE targeting specific version." if server

    warnings << '- No serious risks detected.' if warnings.empty?

    warnings
  end

  def error_response(message)
    {
      error: message,
      timestamp: Time.now.strftime('%H:%M:%S %d/%m/%Y')
    }
  end
end
