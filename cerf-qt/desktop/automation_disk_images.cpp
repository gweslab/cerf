#include "automation_params.h"
#include "automation_server.h"

#include "../automation_option.h"

#include <cerfcore/core/cerf_emulator.h>
#include <cerfcore/core/cerf_paths.h>
#include <cerfcore/core/service.h>
#include <cerfcore/storage/disk_image_host_import.h>
#include <cerfcore/storage/disk_image_jobs.h>
#include <cerfcore/storage/disk_images.h>

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace cerffrontend {

namespace {

constexpr char kSaveUnfinishedText[] = "the last save of the image did not finish; open it in the file system manager";

const char* PhaseName(cerfcore::DiskImageJob::Phase phase) {
    switch (phase) {
        case cerfcore::DiskImageJob::Phase::kIdle:      return "idle";
        case cerfcore::DiskImageJob::Phase::kRunning:   return "running";
        case cerfcore::DiskImageJob::Phase::kDone:      return "done";
        case cerfcore::DiskImageJob::Phase::kFailed:    return "failed";
        case cerfcore::DiskImageJob::Phase::kCancelled: return "cancelled";
    }
    return "";
}

const char* FileSystemName(cerfcore::DiskFileSystem fs) {
    switch (fs) {
        case cerfcore::DiskFileSystem::kFat12: return "fat12";
        case cerfcore::DiskFileSystem::kFat16: return "fat16";
        case cerfcore::DiskFileSystem::kFat32: return "fat32";
    }
    return "";
}

void RequireAbsolute(const std::string& path) {
    if (!cerfcore::IsAbsoluteHostPath(path))
        throw AutomationError(AutomationServer::kInvalidParams, "paths must be absolute");
}

class AutomationDiskImages : public cerfcore::Service {
public:
    using cerfcore::Service::Service;

    bool ShouldRegister() override { return AutomationRequested(emu_.Argc(), emu_.Argv()); }

    void OnReady() override {
        auto& server = emu_.Get<AutomationServer>();
        server.AddMethod("disk_image.create",
                         "Builds a FAT disk image from host files and folders. Replies when the image is written.",
                         {{"path", "string", true, "absolute path of the image to write"},
                          {"file_system", "string", true, "fat16 or fat32"},
                          {"sources", "string[]", true, "absolute host paths that go into the root of the image"},
                          {"size_mb", "int", false, "image size; the smallest size that holds the files when absent"}},
                         "{result: done|failed|cancelled, reason, subject, bytes}",
                         [this](const AutomationCall& call) { Create(call); });
        server.AddMethod("disk_image.list", "Lists the files and folders of a FAT disk image.",
                         {{"path", "string", true, "absolute path of the image"}},
                         "{file_system, bytes, entries: [{path, directory, size, modified_ms}]}",
                         [this](const AutomationCall& call) { List(call); });
        server.AddMethod("disk_image.copy_out",
                         "Copies files and folders of a FAT disk image into a host folder. Replies when the copy ends.",
                         {{"path", "string", true, "absolute path of the image"},
                          {"host_folder", "string", true, "absolute path of the host folder"},
                          {"items", "string[]", false, "image paths such as \\\\folder\\\\file; all when absent"}},
                         "{result: done|failed|cancelled, reason, subject}",
                         [this](const AutomationCall& call) { CopyOut(call); });
        emu_.Get<cerfcore::DiskImageJobs>().Subscribe([this](const cerfcore::DiskImageJob& job) { Finished(job); });
    }

private:
    void Finished(const cerfcore::DiskImageJob& job) {
        if (job.phase == cerfcore::DiskImageJob::Phase::kRunning) return;
        std::optional<AutomationCall> call;
        uint64_t                      bytes = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!pending_ || job.id != pending_job_) {
                unclaimed_ = job;
                return;
            }
            call  = std::move(pending_);
            bytes = pending_bytes_;
            pending_.reset();
        }
        Reply(*call, job, bytes);
    }

    void Reply(const AutomationCall& call, const cerfcore::DiskImageJob& job, uint64_t bytes) {
        AutomationJson result{{"result", PhaseName(job.phase)}, {"reason", job.reason}, {"subject", job.subject}};
        if (job.kind == cerfcore::DiskImageJob::Kind::kSave) result["bytes"] = bytes;
        call.Reply(std::move(result));
    }

    void Hold(const AutomationCall& call, uint64_t bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (pending_) throw AutomationError(AutomationServer::kRefused, "another disk image job runs");
        pending_       = call;
        pending_bytes_ = bytes;
        pending_job_   = 0;
    }

    void Release() {
        std::lock_guard<std::mutex> lock(mutex_);
        pending_.reset();
    }

    void Claim(uint64_t job) {
        std::optional<AutomationCall> call;
        cerfcore::DiskImageJob        finished;
        uint64_t                      bytes = 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_job_ = job;
            if (!unclaimed_ || unclaimed_->id != job) return;
            finished = *unclaimed_;
            call     = std::move(pending_);
            bytes    = pending_bytes_;
            pending_.reset();
        }
        Reply(*call, finished, bytes);
    }

    void Create(const AutomationCall& call) {
        const AutomationParams params(call.Params());
        const std::string      path = params.String("path");
        RequireAbsolute(path);
        const std::string fs_name = params.String("file_system");
        if (fs_name != "fat16" && fs_name != "fat32")
            throw AutomationError(AutomationServer::kInvalidParams, "file_system must be fat16 or fat32");
        const cerfcore::DiskFileSystem fs =
            fs_name == "fat16" ? cerfcore::DiskFileSystem::kFat16 : cerfcore::DiskFileSystem::kFat32;
        const std::vector<std::string> sources = params.Strings("sources");
        for (const std::string& source : sources) RequireAbsolute(source);
        auto tree = std::make_shared<cerfcore::DiskImageTree>();
        const cerfcore::DiskImageImport imported =
            cerfcore::DiskImageHostImport().Import(*tree, cerfcore::DiskImageTree::kRoot, sources);
        if (!imported.invalid_names.empty() || !imported.unreadable.empty() || !imported.too_large.empty())
            throw AutomationError(AutomationServer::kRefused, "some sources cannot go into a FAT image");
        const auto& images = emu_.Get<cerfcore::DiskImages>();
        uint64_t    bytes  = images.MinimumBytes(*tree, fs);
        if (const std::optional<int64_t> mb = params.OptionalInteger("size_mb")) {
            if (*mb <= 0) throw AutomationError(AutomationServer::kInvalidParams, "size_mb must be positive");
            bytes = images.FittedBytes(static_cast<uint64_t>(*mb) << 20);
        }
        Hold(call, bytes);
        cerfcore::DiskImageSave save;
        save.tree        = tree;
        save.target      = path;
        save.file_system = fs;
        save.bytes       = bytes;
        uint64_t                        job   = 0;
        const cerfcore::DiskImageStart  start = emu_.Get<cerfcore::DiskImageJobs>().StartSave(std::move(save), &job);
        Started(start, job);
    }

    void Started(cerfcore::DiskImageStart start, uint64_t job) {
        if (start == cerfcore::DiskImageStart::kStarted) {
            Claim(job);
            return;
        }
        Release();
        switch (start) {
            case cerfcore::DiskImageStart::kBusy:
                throw AutomationError(AutomationServer::kRefused, "another disk image job runs");
            case cerfcore::DiskImageStart::kDoesNotFit:
                throw AutomationError(AutomationServer::kRefused,
                                      "the files do not fit an image of that size and file system");
            case cerfcore::DiskImageStart::kSaveUnfinished:
                throw AutomationError(AutomationServer::kRefused, kSaveUnfinishedText);
            case cerfcore::DiskImageStart::kInvalid:
            case cerfcore::DiskImageStart::kStarted:
                break;
        }
        throw AutomationError(AutomationServer::kInvalidParams, "the job has nothing to do");
    }

    void AppendEntries(const cerfcore::DiskImageTree& tree, uint32_t folder, AutomationJson& out) const {
        for (const uint32_t id : tree.Children(folder)) {
            const cerfcore::DiskImageNode& node = *tree.Node(id);
            out.push_back(AutomationJson{{"path", tree.PathOf(id)},
                                         {"directory", node.directory},
                                         {"size", node.size},
                                         {"modified_ms", node.modified_ms}});
            if (node.directory) AppendEntries(tree, id, out);
        }
    }

    cerfcore::DiskImageOpened OpenImage(const std::string& path) const {
        RequireAbsolute(path);
        cerfcore::DiskImageOpened opened = emu_.Get<cerfcore::DiskImages>().Open(path);
        if (opened.status == cerfcore::DiskImageOpened::Status::kSaveUnfinished)
            throw AutomationError(AutomationServer::kRefused, kSaveUnfinishedText);
        if (opened.status == cerfcore::DiskImageOpened::Status::kSaveRunning)
            throw AutomationError(AutomationServer::kRefused, "a save of the image is running");
        if (opened.status != cerfcore::DiskImageOpened::Status::kOpened)
            throw AutomationError(AutomationServer::kRefused, "the image cannot be read as a FAT volume");
        return opened;
    }

    void List(const AutomationCall& call) {
        const cerfcore::DiskImageOpened opened = OpenImage(AutomationParams(call.Params()).String("path"));
        AutomationJson entries = AutomationJson::array();
        AppendEntries(*opened.tree, cerfcore::DiskImageTree::kRoot, entries);
        call.Reply(AutomationJson{
            {"file_system", FileSystemName(opened.file_system)}, {"bytes", opened.bytes}, {"entries", std::move(entries)}});
    }

    uint32_t FindPath(const cerfcore::DiskImageTree& tree, uint32_t folder, const std::string& path) const {
        for (const uint32_t id : tree.Children(folder)) {
            if (tree.PathOf(id) == path) return id;
            if (tree.Node(id)->directory)
                if (const uint32_t found = FindPath(tree, id, path)) return found;
        }
        return 0u;
    }

    void CopyOut(const AutomationCall& call) {
        const AutomationParams params(call.Params());
        const std::string      path   = params.String("path");
        const std::string      folder = params.String("host_folder");
        RequireAbsolute(folder);
        const cerfcore::DiskImageOpened opened = OpenImage(path);
        cerfcore::DiskImageCopyOut copy;
        copy.tree         = opened.tree;
        copy.source_image = path;
        copy.host_folder  = folder;
        if (params.Find("items") == nullptr) copy.nodes = opened.tree->Children(cerfcore::DiskImageTree::kRoot);
        else
            for (const std::string& item : params.Strings("items")) {
                const uint32_t id = FindPath(*opened.tree, cerfcore::DiskImageTree::kRoot, item);
                if (id == 0u) throw AutomationError(AutomationServer::kInvalidParams, "no such item: " + item);
                copy.nodes.push_back(id);
            }
        Hold(call, 0u);
        uint64_t                       job   = 0;
        const cerfcore::DiskImageStart start = emu_.Get<cerfcore::DiskImageJobs>().StartCopyOut(std::move(copy), &job);
        Started(start, job);
    }

    std::mutex                            mutex_;
    std::optional<AutomationCall>         pending_;
    uint64_t                              pending_bytes_ = 0;
    uint64_t                              pending_job_   = 0;
    std::optional<cerfcore::DiskImageJob> unclaimed_;
};

}

REGISTER_SERVICE(AutomationDiskImages);

}
