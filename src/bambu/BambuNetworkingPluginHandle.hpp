#ifndef SLIC3R_BAMBU_NET_PLUGIN_HANDLE_HPP
#define SLIC3R_BAMBU_NET_PLUGIN_HANDLE_HPP

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace Slic3r {
namespace bambu {

struct PluginHandleConfig {
    std::string plugin_path;
    std::string log_dir;
    std::string config_dir;
    std::string country_code;

    std::map<std::string, std::string> extra_http_headers;

    std::string cert_dir;
    std::string cert_file;
};

class BambuNetworkingPluginHandle {
public:
    explicit BambuNetworkingPluginHandle(PluginHandleConfig cfg = {});
    virtual ~BambuNetworkingPluginHandle();

    BambuNetworkingPluginHandle(const BambuNetworkingPluginHandle&)            = delete;
    BambuNetworkingPluginHandle& operator=(const BambuNetworkingPluginHandle&) = delete;

    virtual bool init();

    virtual bool agent_ready() const;

    // Raw plugin agent/context pointer (the value returned by create_agent and
    // passed as arg1 to every plugin export). Exposed for in-process tooling
    // that needs to reach agent-relative sub-objects directly.
    void* raw_agent() const;

    virtual std::string plugin_version() const;

    virtual bool is_user_login() const;

    virtual bool is_server_connected() const;
    virtual int  connect_server();

    virtual bool get_user_print_info(unsigned int* http_code,
                                     std::string*  http_body) const;

    virtual int subscribe_device  (const std::string& dev_id);
    virtual int unsubscribe_device(const std::string& dev_id);
    virtual int change_user       (const std::string& user_info);

    // Cloud MQTT session control. start_subscribe("app") brings up the cloud
    // MQTT connection the plugin uses to publish (and SIGN) device commands;
    // without it, send_message returns CONNECT_FAILED. refresh_connection
    // re-establishes a dropped session. raw_is_server_connected() reports the
    // plugin's own view (not the host override).
    virtual int  start_subscribe(const std::string& module);
    virtual int  stop_subscribe (const std::string& module);
    virtual int  refresh_connection();
    virtual bool raw_is_server_connected() const;

    virtual int publish_to_device(const std::string& dev_id,
                                  const std::string& json_payload,
                                  int                qos);

    struct CloudUploadParams {
        std::string dev_id;
        std::string dev_ip;
        std::string access_code;
        std::string local_file_path;
        std::string project_name;
        std::string connection_type;
        bool        use_ssl_for_ftp  = true;
        bool        use_ssl_for_mqtt = true;

        std::string task_name;
        std::string preset_name;
        std::string config_filename;
        int         plate_index            = 0;
        std::string nozzle_mapping;
        std::string ams_mapping;
        std::string ams_mapping2;
        std::string ams_mapping_info;
        std::string nozzles_info;
        std::string comments;
        int         origin_profile_id      = 0;
        int         stl_design_id          = 0;
        std::string origin_model_id;
        std::string print_type;
        std::string dst_file;
        std::string dev_name;
        bool        task_bed_leveling          = false;
        bool        task_flow_cali             = false;
        bool        task_vibration_cali        = false;
        bool        task_layer_inspect         = false;
        bool        task_record_timelapse      = false;
        bool        task_timelapse_use_internal= false;
        bool        task_use_ams               = false;
        std::string task_bed_type;
        std::string extra_options;
        int         auto_bed_leveling          = 0;
        int         auto_flow_cali              = 0;
        int         auto_offset_cali            = 0;
        int         extruder_cali_manual_mode  = -1;
        bool        task_ext_change_assist     = false;
        bool        try_emmc_print             = false;
    };
    virtual int upload_gcode_to_sdcard(const CloudUploadParams& params);

    using MessageReceiver =
        std::function<void(std::string topic,
                           std::vector<uint8_t> payload,
                           uint8_t qos)>;

    virtual int connect_printer(const std::string& dev_id,
                                const std::string& dev_ip,
                                const std::string& username,
                                const std::string& password,
                                bool               use_ssl);

    virtual int set_user_selected_machine(const std::string& dev_id);

    virtual void install_device_cert(const std::string& dev_id, bool lan_only);

    virtual int disconnect_printer();

    virtual int send_message_to_printer(const std::string& dev_id,
                                        const std::string& json_payload,
                                        int                qos);

    struct LocalPrintParams {
        std::string dev_id;
        std::string dev_ip;
        std::string access_code;
        std::string local_file_path;
        std::string project_name;
        std::string connection_type;
        bool        use_ssl_for_ftp  = true;
        bool        use_ssl_for_mqtt = true;

        std::string task_name;
        std::string preset_name;
        std::string config_filename;
        int         plate_index            = 0;
        std::string nozzle_mapping;
        std::string ams_mapping;
        std::string ams_mapping2;
        std::string ams_mapping_info;
        std::string nozzles_info;
        std::string comments;
        int         origin_profile_id      = 0;
        int         stl_design_id          = 0;
        std::string origin_model_id;
        std::string print_type;
        std::string dst_file;
        std::string dev_name;
        bool        task_bed_leveling          = false;
        bool        task_flow_cali             = false;
        bool        task_vibration_cali        = false;
        bool        task_layer_inspect         = false;
        bool        task_record_timelapse      = false;
        bool        task_timelapse_use_internal= false;
        bool        task_use_ams               = false;
        std::string task_bed_type;
        std::string extra_options;
        int         auto_bed_leveling          = 0;
        int         auto_flow_cali              = 0;
        int         auto_offset_cali            = 0;
        int         extruder_cali_manual_mode  = -1;
        bool        task_ext_change_assist     = false;
        bool        try_emmc_print             = false;

    };
    virtual int start_local_print_with_record(const LocalPrintParams& params);

    // Cloud print entry (bambu_network_start_print). Used by the app-cert
    // capture hook: the cloud path signs create_task early (before any
    // upload), loading the account app cert + key into plugin memory.
    virtual int start_cloud_print(const LocalPrintParams& params);

    virtual int start_local_print(const LocalPrintParams& params);

    virtual int start_sdcard_print(const LocalPrintParams& params);

    // Cloud print (bambu_network_start_print): drives the full cloud pipeline
    // (POST /project -> upload -> PATCH /project -> POST /my/task). Stage-based
    // cancel via BAMBU_NET_PRINT_CANCEL_AFTER_STAGE lets a caller abort before or
    // after create_task fires.
    virtual int start_cloud_print(const CloudUploadParams& params);

    virtual bool is_local_connected() const;

    // Number of device_cert_installed control events observed from the plugin.
    virtual unsigned device_cert_installed_count() const;

    virtual void register_local_message_receiver  (const std::string& dev_id,
                                                   MessageReceiver    cb);
    virtual void unregister_local_message_receiver(const std::string& dev_id);

    virtual void register_local_connected_callback(
        std::function<void(int return_code, int reason_code)> cb);

    void deliver_local_message_for_test(const std::string& dev_id,
                                        const std::string& payload);
    void deliver_local_connected_for_test(bool connected);

    virtual void register_receiver  (const std::string& dev_id,
                                     MessageReceiver    cb);
    virtual void unregister_receiver(const std::string& dev_id);

    void deliver_message_for_test(const std::string& dev_id,
                                  const std::string& payload);

    virtual int get_camera_url(const std::string& dev_id,
                               std::string*       url_out,
                               int                timeout_ms = 10000);

    void deliver_server_connected_for_test(bool connected);

protected:

    void set_agent_ready_for_test(bool ready);

    void dispatch_message(const std::string& dev_id,
                          const std::string& payload);

    void dispatch_local_message(const std::string& dev_id,
                                const std::string& payload);

    void dispatch_local_connected(bool connected);

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
}

#endif
