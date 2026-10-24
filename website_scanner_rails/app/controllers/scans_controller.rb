class ScansController < ApplicationController
  before_action :set_scan_params, only: [:create]

  # POST /api/scan
  def create
    scanner = SecurityScanner.new(@url)
    result = scanner.scan

    if result[:error]
      render json: { error: result[:error] }, status: :bad_request
    else
      render json: result, status: :ok
    end
  rescue StandardError => e
    render json: { error: "Scan failed: #{e.message}" }, status: :internal_server_error
  end

  private

  def set_scan_params
    @url = params[:url]
    render json: { error: 'URL is required' }, status: :bad_request unless @url.present?
  end
end
